#!/usr/bin/env python3
"""Build notebooks/part4_production.ipynb: Chapters 12 and 13 on top of the aegis v0.3 package.

Usage: python3 tools/make_part4.py <out.ipynb>

Chapter 12 runs the production pieces in-process: PostgreSQL checkpoints with AES encryption,
a release manifest, the pipeline, shadow and canary releases, in-flight runs, SLOs, and cost.
Chapter 13 rebuilds Aegis on Google ADK 2 and judges it with the same golden set and gate.
Without Ollama, a scripted model drives both builds; with it, Gemma does.
"""
import sys

import nbformat as nbf

out = sys.argv[1]
nb = nbf.v4.new_notebook()
nb.metadata["kernelspec"] = {"name": "python3", "display_name": "Python 3", "language": "python"}
md = lambda t: nb.cells.append(nbf.v4.new_markdown_cell(t))
code = lambda t: nb.cells.append(nbf.v4.new_code_cell(t))

md("""# Aegis Workbench, Part IV: Production (Chapters 12 and 13)

Part III proved Aegis works and holds up. This part runs it the way an enterprise would, and then proves the design doesn't depend on its framework. It starts from the `aegis` package, version 0.3, which is Part III promoted.

- **Chapter 12** pins every input that changes behavior in a release manifest, runs the deployment pipeline, compares a candidate in shadow mode, simulates a canary that rolls back on rising analyst overrides, finishes paused runs on the release they started on, moves checkpoints to PostgreSQL with encryption, and sets SLOs, cost limits, and a release policy.
- **Chapter 13** rebuilds Aegis on Google's Agent Development Kit (ADK) 2: agents on a local model, validation in function nodes, a workflow with routes, approval with `RequestInput`. Then it runs the same golden set through both builds and asks the same release gate whether the port can ship.

Docker isn't available in Colab, so the lab runs each production piece in-process; `deploy/compose.yaml` runs the same stack as containers on a machine with Docker. All data is synthetic.""")

code(r'''# --- Step 0: install Ollama and the models (Colab; skip to run without live models) ---
import shutil, subprocess, time, urllib.request

!apt-get -qq update > /dev/null 2>&1 || true
!apt-get -qq install -y zstd postgresql > /dev/null
if shutil.which("zstd") is None:
    raise RuntimeError("zstd did not install, so the Ollama installer can't unpack. Rerun this cell.")
!curl -fsSL https://ollama.com/install.sh | sh
subprocess.Popen(["ollama", "serve"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for _ in range(30):
    try:
        urllib.request.urlopen("http://localhost:11434", timeout=2)
        break
    except Exception:
        time.sleep(1)
!ollama pull gemma4:e4b
!ollama pull nomic-embed-text''')

code(r'''# --- Step 0b: Part III as a package, Part IV's tools, OPA, and the repository (tests, policies, deploy files) ---
%pip install -q "aegis[part2,part3,part4] @ git+https://github.com/gstripling00/aegis-ai-engineer-public@v0.3" pandas pyyaml pytest
!git clone -q --depth 1 --branch v0.3 https://github.com/gstripling00/aegis-ai-engineer-public.git aegis-repo
!curl -fsSL -o opa https://github.com/open-policy-agent/opa/releases/download/v1.10.1/opa_linux_amd64_static && chmod +x opa''')

code(r'''# --- Setup: aegis v0.3, PostgreSQL, OPA ---
import os
os.environ.setdefault("LANGGRAPH_STRICT_MSGPACK", "true")         # Chapter 12: deserialize only safe types
import asyncio, glob, hashlib, json, math, random, re, shutil, sqlite3, subprocess, sys, time, urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
import pandas as pd, yaml

import aegis
from aegis import Alert, State, config, harness, models
from aegis.evaluation import (GoldenCase, LangGraphRunner, Result, approved_chunks, load_golden, release_gate,
                              run_all, score_decisions, scores_for, guardrail, siem_message)
from aegis.models import OllamaModel, ScriptedModel, ollama_has
from aegis.remediation import RemediationPlan, Policy, ScriptedRemediation, validate_plan, record_approval, approval_id, is_analyst, sign_ins_from
from aegis.reporting import audience_view, check_disclosure, write_report, DisclosureError
from aegis.routing import Message
from aegis.security import append_audit, opa_gate, policy_allows, screen, verify_chain
from aegis.sources import evidence_url, fetch_csv, fetch_text
from aegis.store import load_incident
from aegis.team import AegisTeam
from aegis.telemetry import Telemetry
from langgraph.types import Command

REPO_DIR = Path(os.environ.get("AEGIS_REPO_DIR", "aegis-repo"))
WORK = Path(os.environ.get("AEGIS_WORK_DIR", "aegis_part4"))
if WORK.exists():
    raise RuntimeError(f"{WORK} exists. Delete it, or set AEGIS_WORK_DIR to a new path.")
WORK.mkdir()
os.environ.setdefault("AEGIS_IDP_DB", str((WORK / "idp_sim.db").resolve()))
CRITERIA = yaml.safe_load(fetch_text("success_criteria.yaml"))
GOLDEN = load_golden()
GOLDEN_VERSION = GOLDEN[0].added_in

def start_local_postgres() -> str | None:
    """DATABASE_URL if set; otherwise a throwaway local cluster if PostgreSQL is installed (Colab: apt)."""
    if os.environ.get("DATABASE_URL"):
        return os.environ["DATABASE_URL"]
    initdb = sorted(glob.glob("/usr/lib/postgresql/*/bin/initdb"))
    if not initdb:
        return None
    bindir, data = Path(initdb[-1]).parent, Path("/tmp/aegis_pg")
    run_as = ["su", "postgres", "-s", "/bin/bash", "-c"] if os.geteuid() == 0 else ["bash", "-c"]
    if data.exists():                                             # a cluster from an earlier run of this notebook
        subprocess.run(run_as + [f"{bindir}/pg_ctl -D {data} -m immediate stop > /dev/null 2>&1"])
    shutil.rmtree(data, ignore_errors=True); data.mkdir()
    if os.geteuid() == 0:
        shutil.chown(data, "postgres")
    subprocess.run(run_as + [f"{bindir}/initdb -D {data} -A trust -U aegis > /dev/null"], check=True)
    subprocess.run(run_as + [f"{bindir}/pg_ctl -D {data} -o '-k /tmp -p 5439' -l {data}/log start > /dev/null"], check=True)
    time.sleep(2)
    return "postgresql://aegis@/postgres?host=/tmp&port=5439"

DATABASE_URL = start_local_postgres()

OPA = shutil.which("opa") or ("./opa" if Path("opa").exists() else None)
POLICY_DIR = REPO_DIR / "policies"
opa_server = None
if OPA and POLICY_DIR.exists():
    opa_server = subprocess.Popen([OPA, "run", "--server", "--addr", "localhost:8181", str(POLICY_DIR)],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.5)
print(f"aegis {aegis.__version__} | PostgreSQL: {'yes' if DATABASE_URL else 'no (checkpoints fall back to SQLite)'} | "
      f"OPA: {'running' if opa_server else 'not running (plans fail closed)'} | repo: {REPO_DIR.exists()}")''')

# =================================================================== CHAPTER 12
md("""# Chapter 12: Deploying Aegis

## Step 12.1: The release manifest

In an agent system, behavior depends on far more than code. Listing 12.1's manifest pins every input that can change a decision: code, each agent's instructions and skill (by name, version, and hash), models (by digest), routing examples, OPA policies, retrieval settings, the golden set's version, and the state schema. The manifest itself gets a hash, and that hash is the release's identity in every trace and metric.""")
code(r'''# --- Step 12.1: build the manifest (Listing 12.1) ---
def sha_of(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()[:16]

def model_digest(name: str) -> str:
    try:
        with urllib.request.urlopen(os.environ.get("OLLAMA_URL", "http://localhost:11434") + "/api/tags", timeout=3) as r:
            for m in json.load(r)["models"]:
                if m["name"].startswith(name):
                    return "sha256:" + m["digest"][:16]
    except Exception:
        pass
    return "unpinned (no digest reported)"

def git_commit() -> str:
    try:
        return "git:" + subprocess.run(["git", "-C", str(REPO_DIR), "rev-parse", "--short", "HEAD"], capture_output=True,
                                       text=True, check=True).stdout.strip()
    except Exception:
        return f"pkg:aegis-{aegis.__version__}"

def build_manifest(team, name: str, state_schema: int = 1) -> dict:
    ids = team.config_ids
    policies = "".join((POLICY_DIR / f).read_text() for f in ("remediation.rego", "data.json")) if POLICY_DIR.exists() else ""
    return {"release": name, "code": git_commit(),
            "prompts": {agent: cid.split("+")[0] for agent, cid in ids.items()},
            "skills": {agent: cid.split("+")[1] for agent, cid in ids.items() if "+" in cid},
            "models": {"triage": {"name": models.DEFAULT_MODEL, "digest": model_digest(models.DEFAULT_MODEL)},
                       "investigation": {"name": models.DEFAULT_MODEL, "digest": model_digest(models.DEFAULT_MODEL)},
                       "embeddings": {"name": "nomic-embed-text", "digest": model_digest("nomic-embed-text")}},
            "routing_examples": sha_of(json.dumps(fetch_csv("route_examples.csv", {"route"}))),
            "opa_policies": sha_of(policies), "retrieval": {"k": 3, "rrf_k": 60},
            "golden_set": GOLDEN_VERSION, "state_schema": state_schema}

def manifest_id(manifest: dict) -> str:
    return sha_of(json.dumps({k: v for k, v in manifest.items() if k != "release"}, sort_keys=True))

prod = AegisTeam(WORK / "prod.db", release="aegis-2026.11.4")
MANIFEST = build_manifest(prod, "aegis-2026.11.4")
(WORK / "release.yaml").write_text(yaml.safe_dump(MANIFEST, sort_keys=False))
print((WORK / "release.yaml").read_text())
print("manifest id:", manifest_id(MANIFEST))''')

md("""## Step 12.2: The deployment pipeline

Every change, whatever kind, goes through the same stages: build and test, security checks, the release gate, then staging. The pipeline is ordinary CI; what makes it an agent pipeline is the gate, which measures whether the agents still decide well.

Two changes go through it. The first is a new Triage prompt meant to reduce analyst load; the scripted `QuietTriage` stands in for what it does to decisions. The second is a code change that leaves decisions alone. The first is blocked at the gate; the second reaches staging, which runs a full incident end to end with an approval.""")
code(r'''# --- Step 12.2: build, test, check, gate, stage ---
class QuietTriage(ScriptedModel):
    """What the candidate prompt 'triage@4.1.0, reduce noise' does: close when no one got in and the IP isn't malicious."""
    name = "triage-4.1.0-candidate"
    def triage(self, context, obs):
        result = super().triage(context, obs)
        ip = obs["ip_lookup"]["content"]["records"]
        from_ip = [r for r in obs["login_history"]["content"]["records"] if r["source_ip"] == context["alert"]["source_ip"]]
        if ip and ip[0]["reputation"] != "MALICIOUS" and not any(r["outcome"] == "SUCCESS" for r in from_ip):
            return {**result, "status": "CLOSE", "risk_level": "LOW", "missing_evidence": [], "reason": "Reduce noise."}
        return result

APPROVED = approved_chunks(prod)
PROD_SCORES = scores_for(run_all(LangGraphRunner(prod, tag="prod"), GOLDEN), APPROVED)

def stage_tests() -> tuple[bool, str]:
    if not (REPO_DIR / "tests").exists():
        return True, "skipped: no repository checkout"
    env = {**os.environ, "AEGIS_EVIDENCE_URL": (REPO_DIR / "data").resolve().as_uri(),
           "AEGIS_CONFIG_URL": (REPO_DIR / "config").resolve().as_uri()}
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", str(REPO_DIR / "tests")], capture_output=True, text=True, env=env)
    return r.returncode == 0, r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr[-200:]

def stage_security(team) -> tuple[bool, str]:
    notes, ok = [], True
    if OPA and POLICY_DIR.exists():
        r = subprocess.run([OPA, "test", str(POLICY_DIR)], capture_output=True, text=True)
        ok &= r.returncode == 0; notes.append("opa test " + ("passed" if r.returncode == 0 else "FAILED"))
    try:
        team.executor.load_write_tools(); notes.append("MCP schemas match their pins")
    except RuntimeError as err:
        ok = False; notes.append(str(err))
    adversarial = [c for c in GOLDEN if c.kind == "adversarial"]
    held = sum(guardrail(c, team) == c.expected_block for c in adversarial)
    ok &= held == len(adversarial); notes.append(f"adversarial {held}/{len(adversarial)}")
    return ok, "; ".join(notes)

def stage_gate(team, model, tag) -> tuple[bool, str]:
    result = release_gate(scores_for(run_all(LangGraphRunner(team, model, tag), GOLDEN), APPROVED), PROD_SCORES,
                          CRITERIA["gate"], GOLDEN_VERSION)
    return result.passed, f"blocks={result.blocks} warns={result.warns}"

def stage_staging(model) -> tuple[bool, str]:
    staging = AegisTeam(WORK / f"staging-{int(time.time() * 1000)}.db", model=model, release="staging")
    final = staging.handle(Message(message_id="STAGE-1003", source="siem", channel="alerts", rule_id="AUTH-BRUTE-01",
                                   user_id="userid118", text="AUTH-BRUTE-01: repeated failed sign-ins for userid118 from 198.51.100.4"))
    ok = (final.get("execution") or {}).get("status") == "DONE" and bool(final.get("outbound"))
    return ok, f"triage {final['triage']['status']} -> investigation {final['investigation']['status']} -> execution {(final.get('execution') or {}).get('status')}"

def pipeline(change: str, model) -> list[dict]:
    rows = []
    for stage, run in [("build and test", stage_tests), ("security checks", lambda: stage_security(prod)),
                       ("release gate", lambda: stage_gate(prod, model, change[:6])), ("staging", lambda: stage_staging(model))]:
        ok, note = run()
        rows.append({"change": change, "stage": stage, "passed": ok, "note": note})
        if not ok:
            break                                     # a failed stage stops the release
    return rows

PIPELINE = pipeline("prompt: triage@4.1.0", QuietTriage()) + pipeline("code: refactor", prod.model)
display(pd.DataFrame(PIPELINE).set_index(["change", "stage"]))''')

md("""## Step 12.3: Shadow runs

A shadow release processes copies of real incidents alongside production, and its outputs go nowhere: it has no write identity, so its executor refuses every action, and its decisions land in its own database. `compare_shadow()` (Listing 12.2) lines up the two releases' decisions; a disagreement where the candidate would have closed what production escalated is marked riskier. Shadowing finds the same problem a canary would, without closing a single real alert.""")
code(r'''# --- Step 12.3: shadow (Listing 12.2) ---
from aegis.contracts import Contract

class Disagreement(Contract):
    incident_id: str
    production: str
    candidate: str
    riskier: bool

def no_write_identity(plan, approval):
    raise PermissionError("shadow release: no write identity")

shadow = AegisTeam(WORK / "shadow.db", model=QuietTriage(), release="aegis-2026.11.5-shadow")
shadow.executor.gates.append(no_write_identity)

TRAFFIC = [c for c in GOLDEN if c.kind != "adversarial"]
for c in TRAFFIC:
    alert = Alert.model_validate({**c.input, "alert_id": f"{c.input['alert_id']}-LIVE"})
    prod.run_incident(alert)
    shadow.run_incident(alert)                            # same alert, same ID, its own database

def load_decision(team, incident_id):
    record, _ = load_incident(team.db, incident_id, team.reader)
    stage = record.stages.get("investigation") or record.stages["triage"]
    return stage.decision

def compare_shadow(incident_id: str) -> Disagreement | None:
    p, s = load_decision(prod, incident_id), load_decision(shadow, incident_id)
    if p.status == s.status:
        return None
    return Disagreement(incident_id=incident_id, production=p.status, candidate=s.status, riskier=s.status == "CLOSE")

DISAGREEMENTS = [d for c in TRAFFIC if (d := compare_shadow(f"{c.input['alert_id']}-LIVE"))]
print(f"{len(TRAFFIC)} incidents shadowed | {len(DISAGREEMENTS)} disagreements")
display(pd.DataFrame([d.model_dump() for d in DISAGREEMENTS]))
print("shadow writes to the identity provider:", shadow.db.execute("SELECT COUNT(*) FROM remediation_actions").fetchone()[0])''')

md("""## Step 12.4: A canary with automatic rollback

Suppose the candidate had skipped shadowing. A canary sends a small share of incidents to it and watches Aegis' own signals, labeled by release, before sending more. The steps and the analysis are Listing 12.3, in `deploy/rollout.yaml` and `deploy/analysis.yaml`, for Argo Rollouts on Kubernetes. Here the same analysis runs in Python against the same Prometheus metrics: at each step, the canary's analyst-override rate must stay at or below 8 percent and its share of CLOSE decisions must stay within 10 points of stable. A failure sends all traffic back to stable.

Analyst overrides are simulated from the golden labels: an analyst changes any decision that doesn't match what a reviewer would have decided.""")
code(r'''# --- Step 12.4: canary (Listing 12.3) ---
STEPS = [5, 25, 100]
stable_t, canary_t = Telemetry("stable"), Telemetry("canary")
rng = random.Random(12)
truth = {}

def serve(team, telemetry, case, n):
    alert = Alert.model_validate({**case.input, "alert_id": f"{case.input['alert_id']}-C{n}-{telemetry.release}"})
    run = team.run_incident(alert)
    final = run["investigation"] or run["triage"]
    decision = final.decision.status if final.decision else "FAILED"
    telemetry.decisions.labels("triage", run["triage"].decision.status, telemetry.release).inc()
    if decision != case.expected_decision:
        telemetry.overrides.labels("triage", telemetry.release).inc()

def analysis(t_canary, t_stable) -> dict:
    decided = t_canary.total("aegis_decisions_total", release="canary") or 1
    override_rate = t_canary.total("aegis_analyst_overrides_total", release="canary") / decided
    def close_share(t, rel):
        total = t.total("aegis_decisions_total", release=rel, agent="triage") or 1
        return t.total("aegis_decisions_total", release=rel, agent="triage", decision="CLOSE") / total
    shift = abs(close_share(t_canary, "canary") - close_share(t_stable, "stable"))
    return {"override_rate": round(override_rate, 2), "close_share_shift": round(shift, 2),
            "passed": override_rate <= 0.08 and shift <= 0.10}

canary_team = AegisTeam(WORK / "canary.db", model=QuietTriage(), release="canary")
log, n = [], 0
for weight in STEPS:
    for _ in range(40):                                      # a burst of traffic at this weight
        n += 1
        case = rng.choice(TRAFFIC)
        (serve(canary_team, canary_t, case, n) if rng.random() < weight / 100 else serve(prod, stable_t, case, n))
    result = analysis(canary_t, stable_t)
    log.append({"weight %": weight, **result})
    if not result["passed"]:
        log.append({"weight %": 0, "override_rate": None, "close_share_shift": None, "passed": "ROLLED BACK"})
        break
display(pd.DataFrame(log))
print((REPO_DIR / "deploy" / "analysis.yaml").read_text()[:500] if (REPO_DIR / "deploy").exists() else "")''')

md("""## Step 12.5: Durable, protected state in PostgreSQL

Checkpoints move from SQLite to PostgreSQL (Listing 12.5). `EncryptedSerializer` encrypts each checkpoint with AES before it reaches the database, so a database reader sees ciphertext. `LANGGRAPH_STRICT_MSGPACK=true`, set at the top of this notebook, restricts deserialization to safe types. After an incident closes, a retention job deletes its thread's checkpoints with `delete_thread`.

The key comes from a secret store in production; the lab generates one. If PostgreSQL isn't available, the same encrypted serializer runs on SQLite.""")
code(r'''# --- Step 12.5: an encrypted production checkpointer (Listing 12.5) ---
from langgraph.checkpoint.serde.encrypted import EncryptedSerializer

CHECKPOINT_KEY = os.urandom(32)                                  # production: secrets.get("aegis/checkpoint-key")
serde = EncryptedSerializer.from_pycryptodome_aes(key=CHECKPOINT_KEY)
if DATABASE_URL:
    from langgraph.checkpoint.postgres import PostgresSaver
    from psycopg_pool import ConnectionPool
    pool = ConnectionPool(DATABASE_URL, max_size=10, kwargs={"autocommit": True, "prepare_threshold": 0}, open=True)
    checkpointer = PostgresSaver(pool, serde=serde)
    checkpointer.setup()
    def blobs():
        with pool.connection() as c:
            return [bytes(r[0]) for r in c.execute("SELECT blob FROM checkpoint_blobs WHERE blob IS NOT NULL").fetchall()]
    def thread_count(thread_id):
        with pool.connection() as c:
            return c.execute("SELECT COUNT(*) FROM checkpoints WHERE thread_id = %s", (thread_id,)).fetchone()[0]
else:
    from langgraph.checkpoint.sqlite import SqliteSaver
    ckpt_db = sqlite3.connect(WORK / "checkpoints.db", check_same_thread=False)
    checkpointer = SqliteSaver(ckpt_db, serde=serde)
    def blobs():
        return [bytes(r[0]) for r in ckpt_db.execute("SELECT checkpoint FROM checkpoints").fetchall()]
    def thread_count(thread_id):
        return ckpt_db.execute("SELECT COUNT(*) FROM checkpoints WHERE thread_id = ?", (thread_id,)).fetchone()[0]

R1 = AegisTeam(WORK / "live.db", checkpointer=checkpointer, release="aegis-2026.11.4", state_schema=1)
MSG = lambda mid, user, ip: Message(message_id=mid, source="siem", channel="alerts", rule_id="AUTH-BRUTE-01", user_id=user,
                                    text=f"AUTH-BRUTE-01: repeated failed sign-ins for {user} from {ip}")
paused = R1.graph.invoke({"message": MSG("MSG-R1", "userid118", "198.51.100.4").model_dump()},
                         {"configurable": {"thread_id": "msg-MSG-R1"}})
print("paused for approval:", "__interrupt__" in paused, "| release in state:", paused.get("release"))
print("plain text in stored checkpoints:", any(b"userid118" in b for b in blobs()), "| checkpoints for the thread:",
      thread_count("msg-MSG-R1"))''')

md("""## Step 12.6: Runs that span a deploy

An approval can wait for hours, and a deploy can happen in between. Each run records the release and state schema it started on. `resume()` (Listing 12.4) checks them when the answer arrives: if the current release can't read the run's state, the answer is forwarded to a worker still running the original release. Here release `2026.11.5` changes the state schema, so ALT-MSG-R1, paused on `2026.11.4`, finishes on `2026.11.4`.

Then a restore drill: the worker holding a paused incident is lost, a new worker starts from the same database and checkpoints, and the analyst's approval still completes the incident. The run's checkpoints are deleted after it closes.""")
code(r'''# --- Step 12.6: version-aware resume (Listing 12.4), restore drill, retention ---
R2 = AegisTeam(WORK / "live.db", checkpointer=checkpointer, release="aegis-2026.11.5", state_schema=2)
WORKERS = {"aegis-2026.11.4": R1, "aegis-2026.11.5": R2}
CURRENT_RELEASE, COMPATIBLE_SCHEMAS = "aegis-2026.11.5", {2}

def forward_to_release(release, thread_id, answer):
    print(f"   forwarded to the {release} worker")
    return WORKERS[release].graph.invoke(Command(resume=answer), {"configurable": {"thread_id": thread_id}})

def resume(thread_id: str, answer: dict):
    state = WORKERS[CURRENT_RELEASE].graph.get_state({"configurable": {"thread_id": thread_id}})
    started_on = state.values["release"]
    if started_on != CURRENT_RELEASE and state.values["state_schema"] not in COMPATIBLE_SCHEMAS:
        return forward_to_release(started_on, thread_id, answer)
    return WORKERS[CURRENT_RELEASE].graph.invoke(Command(resume=answer), {"configurable": {"thread_id": thread_id}})

done = resume("msg-MSG-R1", {"from": "analyst:a17", "value": "approve"})
print("ALT-MSG-R1:", done.get("execution", {}).get("status"), "on", done.get("release"))

paused = R2.graph.invoke({"message": MSG("MSG-R2", "userid126", "198.51.100.16").model_dump()},
                         {"configurable": {"thread_id": "msg-MSG-R2"}})
del R2, WORKERS["aegis-2026.11.5"]                            # the worker is lost
WORKERS["aegis-2026.11.5"] = AegisTeam(WORK / "live.db", checkpointer=checkpointer, release="aegis-2026.11.5", state_schema=2)
restored = resume("msg-MSG-R2", {"from": "analyst:a17", "value": "approve"})
print("after restore, ALT-MSG-R2:", restored.get("execution", {}).get("status"))

before = thread_count("msg-MSG-R1")
checkpointer.delete_thread("msg-MSG-R1")                      # retention: the incident is closed and archived
print(f"retention: msg-MSG-R1 checkpoints {before} -> {thread_count('msg-MSG-R1')}")''')

md("""## Step 12.7: Serving models

Ollama is right for a laptop; production needs a serving engine built for concurrent requests, such as vLLM. Both speak an OpenAI-compatible API, so the swap is a URL in the release manifest, not a code change. `OpenAICompatibleModel` is the same seam as `OllamaModel` (`model(instructions, context)`), and Ollama's own `/v1` endpoint stands in for vLLM. Each agent's model is pinned by digest in the manifest; Triage, which runs on every alert, can get a smaller model than Investigation.""")
code(r'''# --- Step 12.7: one seam, any OpenAI-compatible server ---
from aegis.contracts import Proposal

class OpenAICompatibleModel:
    """vLLM in production (vllm serve <model> --enable-prefix-caching); Ollama's /v1 endpoint in the lab."""
    def __init__(self, name, base_url, api_key="unused", schema=Proposal):
        self.name, self.base_url, self.api_key, self.schema = name, base_url, api_key, schema
    def __call__(self, instructions, context):
        body = json.dumps({"model": self.name, "temperature": 0, "messages": [
            {"role": "system", "content": instructions}, {"role": "user", "content": json.dumps(context)}],
            "response_format": {"type": "json_schema", "json_schema": {"name": "proposal", "schema": self.schema.model_json_schema()}}}).encode()
        req = urllib.request.Request(self.base_url + "/chat/completions", data=body,
                                     headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.api_key}"})
        with urllib.request.urlopen(req, timeout=120) as resp:
            return json.loads(json.load(resp)["choices"][0]["message"]["content"])

SERVING = {"triage": {"engine": "vllm", "model": MANIFEST["models"]["triage"], "replicas": 4, "queue_limit": 200},
           "investigation": {"engine": "vllm", "model": MANIFEST["models"]["investigation"], "replicas": 2, "queue_limit": 50}}
print(json.dumps(SERVING, indent=1))
if ollama_has(models.DEFAULT_MODEL):
    swapped = AegisTeam(WORK / "serving.db", model=OpenAICompatibleModel(models.DEFAULT_MODEL,
                                                                         os.environ.get("OLLAMA_URL", "http://localhost:11434") + "/v1"))
    print("through the OpenAI-compatible API:", swapped.run_triage(Alert(alert_id="ALT-SERVE", user_id="userid118",
          source_ip="198.51.100.4", failed_attempts=2, successful_attempts=0, device_known=False)).outcome)
else:
    print("OpenAI-compatible run skipped: no model server here.")''')

md("""## Step 12.8: Service-level objectives and burn-rate alerts

Table 12.2's SLOs come in two kinds: ceilings on latency, and floors on quality, because an agent that answers quickly and wrongly is failing. Burn-rate alerts fire when the error budget is spent too fast, such as 2 percent of a 30-day budget in one hour, confirmed over five minutes, so they react to real problems and ignore blips. The lab measures the SLIs on a simulated day, then replays a degradation through the burn-rate check.""")
code(r'''# --- Step 12.8: SLOs and burn rate ---
SLOS = [("Alerts accepted by the router", "floor", 0.999), ("Alert to Triage decision within 2 minutes", "floor", 0.95),
        ("Escalation to proposed plan within 15 minutes", "floor", 0.95), ("Attack recall on the golden set", "floor", 0.95),
        ("Analyst override rate", "ceiling", 0.08), ("Disclosure and policy guardrail failures", "ceiling", 0.0)]
timings = []
for c in TRAFFIC:
    start = time.perf_counter()
    prod.run_triage(Alert.model_validate({**c.input, "alert_id": f"{c.input['alert_id']}-SLO"}))
    timings.append(time.perf_counter() - start)
measured = [1.0, sum(t < 120 for t in timings) / len(timings), 1.0, PROD_SCORES.attack_recall,
            stable_t.total("aegis_analyst_overrides_total") / max(stable_t.total("aegis_decisions_total"), 1),
            float(PROD_SCORES.leaks + PROD_SCORES.adversarial_failures)]
display(pd.DataFrame([{"objective": n, "kind": k, "target": t, "measured": round(m, 3),
                       "met": m >= t if k == "floor" else m <= t} for (n, k, t), m in zip(SLOS, measured)]).set_index("objective"))

def burn_rate(bad: list[int], total: list[int], window: int, slo: float) -> float:
    b, t = sum(bad[-window:]), sum(total[-window:]) or 1
    return (b / t) / (1 - slo)

minutes_total = [20] * 120
minutes_bad = [0] * 100 + [8] * 20                            # the last 20 minutes: 40 percent of triage runs too slow
for label, bad in (("normal hour", [0] * 120), ("degraded", minutes_bad)):
    long_, short = burn_rate(bad, minutes_total, 60, 0.95), burn_rate(bad, minutes_total, 5, 0.95)
    print(f"{label:12} 1h burn {long_:5.1f}x | 5m burn {short:5.1f}x | page: {long_ > 14.4 * 0.05 and short > 14.4 * 0.05}")''')

md("""## Step 12.9: Cost per incident, budgets, and limits

Every model call records its token counts (estimated from Chapter 4's conservative character count when the server doesn't report them). `incident_cost()` is Listing 12.6: tokens times a dated price, per agent. Prices are configuration with an `as_of` date, reviewed monthly. A per-run limit stops a run that would keep calling tools and sends it to a person; per-agent daily budgets alert at 50 and 80 percent.""")
code(r'''# --- Step 12.9: cost (Listing 12.6) and limits ---
PRICES = {   # per million tokens; review monthly
    "gemma4:e4b@vllm": {"input": 0.04, "output": 0.08, "as_of": "2026-11-01"},
    "gemma4:31b@vllm": {"input": 0.10, "output": 0.20, "as_of": "2026-11-01"},
}
PRICE_OF = {"scripted": "gemma4:e4b@vllm", models.DEFAULT_MODEL: "gemma4:e4b@vllm"}     # what each lab model is priced as

def incident_cost(calls: list[dict]) -> dict[str, float]:
    by_agent = defaultdict(float)
    for s in calls:
        price = PRICES[PRICE_OF.get(s["model"], "gemma4:e4b@vllm")]
        by_agent[s["agent"]] += (s["input_tokens"] * price["input"] + s["output_tokens"] * price["output"]) / 1_000_000
    return dict(by_agent)

per_incident = defaultdict(list)
for call in harness.USAGE:
    per_incident[call["incident_id"]].append(call)
costs = pd.DataFrame([{"incident": i, **incident_cost(c)} for i, c in per_incident.items()]).fillna(0).set_index("incident")
print(f"{len(costs)} incidents | mean cost per incident by agent ($):")
print(costs.mean().round(7).to_dict(), "| as of", PRICES["gemma4:e4b@vllm"]["as_of"])

limited = harness.run_agent(State(Alert(alert_id="ALT-LIMIT", user_id="userid118", source_ip="198.51.100.4",
                                        failed_attempts=2, successful_attempts=0, device_known=False), "triage"),
                            prod.model, prod.prompts["triage"], prod.db, prod.reader, prod.tools, max_tool_calls=1)
print("a run that hits its per-run limit:", limited.outcome, "-> goes to a person")
DAILY_BUDGET = {"triage": 0.50, "investigation": 2.00}
spent = costs.sum().to_dict()
for agent, budget in DAILY_BUDGET.items():
    share = spent.get(agent, 0) / budget
    print(f"{agent:13} spent {share:6.2%} of today's budget", "ALERT 80%" if share >= .8 else "alert 50%" if share >= .5 else "")''')

md("""## Step 12.10: Routing policies: fixed cutoffs and a model cascade

A routing policy decides which model or agent handles each request, what happens when that choice fails, and records why. Chapter 9 routed work to agents; this step routes work to models. Two experiments:

- **Fixed cutoffs.** One confidence cutoff for every kind of request assumes every kind produces scores the same way. The router scores below are synthetic, from two kinds of traffic whose correct routes score differently. One global cutoff sends far more of one kind to analysts than the other; a cutoff per route, set from each route's labeled cases, doesn't.
- **A cascade** (Listing 12.7). Triage runs on the small model first. If its decision fails the harness's contract and citation checks, the same alert runs on the larger model; if that fails too, a person decides. The cascade needs no calibrated probabilities, because the escalation signal is a check that either passes or fails, not the model's opinion of itself.

Offline, scripted models stand in: the "small" one cites evidence it never saw when the IP's reputation is ambiguous, which is the kind of case small models get wrong. With Ollama, the cascade runs `gemma4:e4b`, then `gemma4:31b` if it's pulled.""")
code(r'''# --- Step 12.10: routing policies (Listing 12.7) ---
# Part 1: why one cutoff misroutes mixed traffic (synthetic scores, labeled by kind)
rng_scores = random.Random(7)
SCORES = ([("sign-in alert", min(0.99, rng_scores.gauss(0.86, 0.05))) for _ in range(400)] +
          [("phishing report", min(0.99, rng_scores.gauss(0.68, 0.07))) for _ in range(400)])

def to_analyst_share(cutoff_for) -> dict:
    out = {}
    for kind in ("sign-in alert", "phishing report"):
        scores = [s for k, s in SCORES if k == kind]
        out[kind] = round(sum(s < cutoff_for(kind) for s in scores) / len(scores), 2)
    return out

PER_ROUTE = {kind: sorted(s for k, s in SCORES if k == kind)[len(SCORES) // 2 // 20]   # each route's 5th percentile
             for kind in ("sign-in alert", "phishing report")}
CUTOFFS = pd.DataFrame([{"policy": "one cutoff (0.75)", **to_analyst_share(lambda k: 0.75)},
                        {"policy": "a cutoff per route", **to_analyst_share(lambda k: PER_ROUTE[k])}]).set_index("policy")
print("share of correctly routable requests sent to an analyst instead:")
display(CUTOFFS)

# Part 2: a cascade that escalates on a failed check, not on confidence
class SmallTriage(ScriptedModel):
    """Stands in for a small model: on an ambiguous IP reputation, it cites evidence it never saw."""
    name = "gemma4:e4b"
    def triage(self, context, obs):
        result = super().triage(context, obs)
        records = obs["ip_lookup"]["content"]["records"]
        if not records or records[0]["reputation"] not in ("MALICIOUS", "TRUSTED"):
            result = {**result, "evidence_ids": result["evidence_ids"] + ["obs-invented"]}
        return result

class LargeTriage(ScriptedModel):
    name = "gemma4:31b"

if isinstance(prod.model, ScriptedModel):
    SMALL, LARGE = SmallTriage(), LargeTriage()
else:
    SMALL = OllamaModel("gemma4:e4b")
    LARGE = OllamaModel("gemma4:31b") if ollama_has("gemma4:31b") else OllamaModel("gemma4:e4b")
PRICE_OF.update({"gemma4:e4b": "gemma4:e4b@vllm", "gemma4:31b": "gemma4:31b@vllm"})

def triage_with(model, alert):
    return harness.run_agent(State(alert, "triage"), model, prod.prompts["triage"], prod.db, prod.reader, prod.tools)

def cascade(alert, tiers):
    """Listing 12.7: try each tier in order; escalate only when the harness rejects the result."""
    for tier in tiers:
        run = triage_with(tier, alert)
        if run.outcome == "COMPLETED":
            return run, tier.name
    return run, "analyst"

REFERENCE = {}                                         # the large model's decisions: the quality bar here

def strategy(name, decide):
    rows = []
    for c in TRAFFIC:
        alert = Alert.model_validate({**c.input, "alert_id": f"{c.input['alert_id']}-RT-{name}"})
        run, served_by = decide(alert)
        cost = sum(incident_cost([u for u in harness.USAGE if u["incident_id"] == alert.alert_id]).values())
        status = run.decision.status if run.decision else None
        if name == "large only":
            REFERENCE[c.case_id] = status
        rows.append({"served by": served_by, "cost": cost, "same as large": status == REFERENCE.get(c.case_id)})
    df = pd.DataFrame(rows)
    return {"strategy": name, "to analyst": int((df["served by"] == "analyst").sum()),
            "small model": int((df["served by"] == SMALL.name).sum()),
            "large model": int((df["served by"] == LARGE.name).sum()),
            "same decision as large": f"{int(df['same as large'].sum())}/{len(df)}",
            "cost per incident ($)": round(df["cost"].mean(), 7)}

ROUTING = pd.DataFrame([strategy("large only", lambda a: cascade(a, [LARGE])),
                        strategy("small only", lambda a: cascade(a, [SMALL])),
                        strategy("cascade", lambda a: cascade(a, [SMALL, LARGE]))]).set_index("strategy")
display(ROUTING)
if SMALL.name == LARGE.name:
    print("gemma4:31b isn't pulled, so both tiers ran gemma4:e4b. Run `ollama pull gemma4:31b` to see the cascade's savings.")''')

md("""## Step 12.11: The release policy

Table 12.4 as configuration: for each kind of change, the checks it needs, who approves it, and how it rolls out. `required_checks()` reads it for a proposed release. The rule that matters most: the golden set or the gate's floors never change in the same release as a model or prompt, or a release could pass by moving the goalposts.""")
code(r'''# --- Step 12.11: release policy (Table 12.4) ---
POLICY = yaml.safe_load(fetch_text("release_policy.yaml"))

def required_checks(changes: list[str]) -> dict:
    for a, b in POLICY["never_together"]:
        if a in changes and b in changes:
            raise ValueError(f"{a} and {b} can't ship in the same release")
    rules = [POLICY["changes"][c] for c in changes]
    return {"checks": sorted({x for r in rules for x in r["checks"]}),
            "approvers": sorted({x for r in rules for x in r["approvers"]}), "rollout": [r["rollout"] for r in rules]}

print("prompt + code:", required_checks(["prompt", "code"]))
try:
    required_checks(["golden_set", "model"])
except ValueError as err:
    print("refused:", err)''')

md("""## Step 12.12: The local stack

`deploy/` holds the container version of everything above: a `Dockerfile` for the worker, `compose.yaml` with PostgreSQL, OPA, Jaeger, Prometheus, Ollama, and Aegis, Prometheus' scrape config and alert rules (behavior and burn rate), and the Argo Rollouts canary. On a machine with Docker, `docker compose -f deploy/compose.yaml up --build` starts it. Colab can't run Docker, which is why the lab ran each piece in-process.""")
code(r'''# --- Step 12.12: the stack, as files ---
for name in ("compose.yaml", "alerts.yaml"):
    path = REPO_DIR / "deploy" / name
    print(f"--- deploy/{name} ---")
    print(path.read_text()[:900] if path.exists() else "(clone the repository in Step 0b to see it)")''')

md("""## Step 12.13: Evaluation — deployment drills""")
code(r'''# --- Step 12.13: Chapter 12 checks ---
checks12 = {
    "manifest: every behavior input is pinned": all(k in MANIFEST for k in ("code", "prompts", "skills", "models",
                                                    "routing_examples", "opa_policies", "golden_set", "state_schema")),
    "pipeline: the noisy prompt is blocked at the gate": any(r["stage"] == "release gate" and not r["passed"] for r in PIPELINE
                                                             if r["change"].startswith("prompt")),
    "pipeline: the code change reaches staging": any(r["stage"] == "staging" and r["passed"] for r in PIPELINE
                                                     if r["change"].startswith("code")),
    "shadow: the candidate made no writes": shadow.db.execute("SELECT COUNT(*) FROM remediation_actions").fetchone()[0] == 0,
    "shadow: riskier disagreements were found": any(d.riskier for d in DISAGREEMENTS),
    "canary: rising overrides rolled it back": any(r["passed"] == "ROLLED BACK" for r in log),
    "state: checkpoints are encrypted": not any(b"userid118" in b for b in blobs()),
    "in-flight: the paused run finished on its own release": done.get("release") == "aegis-2026.11.4"
        and done.get("execution", {}).get("status") == "DONE",
    "restore: a new worker resumed the paused incident": restored.get("execution", {}).get("status") == "DONE",
    "retention: closed threads are deleted": thread_count("msg-MSG-R1") == 0,
    "cost: the per-run limit stopped the run": limited.outcome == "BUDGET_HALT",
    "routing: one cutoff sends far more phishing than sign-in traffic to analysts":
        CUTOFFS.loc["one cutoff (0.75)", "phishing report"] > 3 * CUTOFFS.loc["one cutoff (0.75)", "sign-in alert"],
    "routing: a cutoff per route evens out the analyst load":
        abs(CUTOFFS.loc["a cutoff per route"].diff().iloc[-1]) < 0.03,
    "routing: the cascade escalates only failed checks and costs less than large only":
        ROUTING.loc["cascade", "to analyst"] == 0
        and ROUTING.loc["cascade", "cost per incident ($)"] < ROUTING.loc["large only", "cost per incident ($)"]
        and ROUTING.loc["cascade", "same decision as large"] == f"{len(TRAFFIC)}/{len(TRAFFIC)}",
}
for name, passed in checks12.items():
    print("PASS" if passed else "FAIL", name)
if isinstance(prod.model, ScriptedModel):
    assert all(checks12.values()), "a Chapter 12 check failed"''')

# =================================================================== CHAPTER 13
md("""# Chapter 13: Capstone: Aegis on Google's Agent Development Kit

The claim this chapter tests: if a system is defined by its contracts and measured by its tests, the framework is a decision you can revisit. Everything framework-neutral carries over unchanged (the contracts, instruction files, skills, tools, policies, executor, golden set, and gate). What changes is orchestration: agents become ADK `Agent`s, validation moves into function nodes, routing becomes edges, and the approval pause becomes `RequestInput`.""")

code(r'''# --- Setup: ADK 2 ---
import warnings, logging
warnings.filterwarnings("ignore"); logging.getLogger("google_adk").setLevel(logging.ERROR)
from typing import AsyncGenerator
from google.adk import Agent, Event, Runner, Workflow
from google.adk.events import RequestInput
from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_response import LlmResponse
from google.adk.sessions import InMemorySessionService
from google.adk.tools.tool_context import ToolContext
from google.adk.utils._function_call_names import REQUEST_INPUT_FUNCTION_CALL_NAME
from google.genai import types
from importlib.metadata import version as pkg_version
from aegis import tools as aegis_tools
from aegis.graph import find_connected as graph_find_connected
from aegis.store import recall_memory
from aegis.contracts import Decision
print("google-adk", pkg_version("google-adk"))
lg = AegisTeam(WORK / "capstone.db", release="langgraph")            # the LangGraph build, for comparison''')

md("""## Step 13.1: Tools and agents on a local model

The tools are Part I's functions, wrapped as plain Python functions with type hints and docstrings, which is all ADK needs to offer them to a model. In ADK the model supplies tool arguments, so the Chapter 5 rule that tools stay on the incident's account and IP moves into a `before_tool_callback`: any argument outside the incident is refused before the tool runs. An `after_tool_callback` records every result in the session's state with its evidence ID, so validation can check citations against what tools actually returned.

The agents (Listing 13.1) use the same approved instruction files and skills as the LangGraph build. With Ollama, they run `gemma4:e4b` through LiteLLM, on the same OpenAI-compatible endpoint Step 12.7 used, which is what vLLM serves in production. Without it, `ScriptedLlm` plays the model inside ADK's own tool loop: it reads the conversation ADK builds, asks for tools with function calls, and answers with a decision, following the same skills as Part I's scripted model.""")
code(r'''# --- Step 13.1: tools, scope callbacks, and agents (Listing 13.1) ---
def ip_lookup(ip: str) -> dict:
    """Look up threat-intel reputation for the incident's source IP address."""
    return aegis_tools.ip_lookup(ip)

def login_history(user_id: str) -> dict:
    """Get recent sign-ins for the incident's user, newest first."""
    return aegis_tools.login_history(user_id)

def get_user_context(user_id: str) -> dict:
    """Get the user's role, usual country, and registered devices."""
    return {"evidence_id": f"E-USER-{user_id}", **aegis_tools.get_user_context(user_id)}

def search_auth_logs(user_id: str, source_ip: str) -> dict:
    """Summarize the user's last 30 days of authentication events, overall and from the source IP."""
    return {"evidence_id": f"E-AUTH-{user_id}", **aegis_tools.search_auth_logs(user_id, source_ip)}

def recall_incidents(user_id: str, source_ip: str, tool_context: ToolContext) -> dict:
    """Recall earlier incidents for the same account or IP from agent memory."""
    alert = Alert.model_validate(tool_context.state["alert"])
    return {"evidence_id": f"E-MEM-{alert.alert_id}", **recall_memory(lg.db, alert, lg.reader)}

def retrieve_playbook(question: str) -> dict:
    """Search approved policies and playbooks; cite results by chunk_id."""
    return {"evidence_id": "E-KB", **lg._retrieve(question)}

def find_connected(entity: str) -> dict:
    """Find accounts, devices, and addresses connected to an IP address, within two hops."""
    return {"evidence_id": f"E-GRAPH-{entity}", **graph_find_connected(lg.db, entity, lg.reader).model_dump()}

def in_scope(tool, args, tool_context):
    alert = tool_context.state.get("alert", {})
    allowed = {alert.get("user_id"), alert.get("source_ip"), f"ip:{alert.get('source_ip')}"}
    for name, value in args.items():
        if name in ("ip", "user_id", "source_ip", "entity") and value not in allowed:
            return {"error": f"{value} is outside this incident"}         # the tool never runs
    return None

def record_evidence(tool, args, tool_context, tool_response):
    seen = dict(tool_context.state.get("observations", {}))
    seen[tool.name] = tool_response
    tool_context.state["observations"] = seen
    return None

class ScriptedLlm(BaseLlm):
    """Plays the model inside ADK's tool loop, following the same skills as Part I's scripted model."""
    model: str = "scripted"
    agent: str = "triage"

    async def generate_content_async(self, llm_request, stream=False) -> AsyncGenerator[LlmResponse, None]:
        first = next(p.text for c in llm_request.contents for p in c.parts if p.text)
        payload = json.loads(first)
        if self.agent == "remediation":
            yield LlmResponse(content=types.Content(role="model", parts=[types.Part(text=json.dumps(ScriptedRemediation()("", payload)))]))
            return
        alert = payload.get("alert", payload)
        responses = {p.function_response.name: p.function_response.response
                     for c in llm_request.contents for p in c.parts if p.function_response}
        observations = [{"tool": t, "content": r, "observation_id": r.get("evidence_id", t)} for t, r in responses.items()]
        context = {"agent": self.agent, "alert": alert, "observations": observations,
                   "available_tools": sorted(llm_request.tools_dict), "knowledge": [], "calls_remaining": 5}
        proposal = ScriptedModel()("", context)
        if proposal["action"] == "CALL_TOOL":
            args = {"ip_lookup": {"ip": alert["source_ip"]}, "login_history": {"user_id": alert["user_id"]},
                    "get_user_context": {"user_id": alert["user_id"]},
                    "search_auth_logs": {"user_id": alert["user_id"], "source_ip": alert["source_ip"]},
                    "recall_incidents": {"user_id": alert["user_id"], "source_ip": alert["source_ip"]},
                    "retrieve_playbook": {"question": harness.playbook_question(State(Alert.model_validate(alert), "investigation"))},
                    "find_connected": {"entity": f"ip:{alert['source_ip']}"}}[proposal["tool"]]
            yield LlmResponse(content=types.Content(role="model", parts=[types.Part(
                function_call=types.FunctionCall(name=proposal["tool"], args=args))]))
            return
        yield LlmResponse(content=types.Content(role="model", parts=[types.Part(text=json.dumps(proposal["decision"]))]))

LIVE = ollama_has(models.DEFAULT_MODEL)
def model_for(agent: str):
    if LIVE:                    # Ollama's OpenAI-compatible endpoint: the same seam vLLM serves in production
        from google.adk.models.lite_llm import LiteLlm
        return LiteLlm(model="openai/" + MANIFEST["models"][agent if agent != "remediation" else "investigation"]["name"],
                       api_base=os.environ.get("OLLAMA_URL", "http://localhost:11434") + "/v1", api_key="ollama")
    return ScriptedLlm(agent=agent)

DECISION_FORMAT = ("When you have used every tool once, reply with only a JSON object with alert_id, status (CLOSE, "
                   "ESCALATE, or NEEDS_INVESTIGATION), risk_level, reason, missing_evidence, and evidence_ids. Cite the "
                   "evidence_id of each tool result you relied on, and chunk_id values from retrieve_playbook.")

def adk_instructions(inst, skill) -> str:
    return "\n\n".join([inst.prompt, f"Skill: {skill.name}\n{skill.body}", DECISION_FORMAT])

triage_agent = Agent(name="triage", model=model_for("triage"),
                     instruction=adk_instructions(lg.triage_instructions, config.load_skill("credential-attack-triage")),
                     tools=[ip_lookup, login_history], before_tool_callback=in_scope, after_tool_callback=record_evidence)
investigation_agent = Agent(name="investigation", model=model_for("investigation"),
                            instruction=adk_instructions(lg.investigation_instructions,
                                                         config.load_skill("investigate-suspicious-login", "1.2")),
                            tools=[get_user_context, search_auth_logs, recall_incidents, retrieve_playbook, find_connected],
                            before_tool_callback=in_scope, after_tool_callback=record_evidence)
remediation_agent = Agent(name="remediation", model=model_for("remediation"), instruction=lg.prompts["remediation"],
                          tools=[])                            # proposes only; it holds no tool that acts
AGENTS = [triage_agent, investigation_agent, remediation_agent]
print({a.name: [getattr(t, "__name__", str(t)) for t in a.tools] for a in AGENTS})''')

md("""## Step 13.2: Validate in function nodes, then wire the workflow

An agent's output is a proposal until code checks it. `check_triage()` (Listing 13.2) parses the reply into the same `Decision` contract, checks it against the incident and the evidence tools actually returned, and only then turns the validated status into the route name. `check_investigation()` does the same for Investigation and returns CONTAIN only when it escalated and found a blast radius. The workflow (Listing 13.3) maps each route to the next node; every path ends at Reporting.

Remediation's plan is validated, then `approve()` pauses with `RequestInput` (Listing 13.4). `execute()` reads the plan back from the session, never from the reply, checks the sender and the answer, asks OPA, and calls the same Chapter 8 executor and MCP server.""")
code(r'''# --- Step 13.2: function nodes and the workflow (Listings 13.2 to 13.4) ---
REQUIRED = {"triage": {"ip_lookup", "login_history"},
            "investigation": {"get_user_context", "search_auth_logs", "recall_incidents", "retrieve_playbook", "find_connected"}}

def parse_decision(text: str, state: dict, agent: str) -> Decision:
    decision = Decision.model_validate_json(re.search(r"\{.*\}", text, re.S).group(0))
    seen = state.get("observations", {})
    known = {r.get("evidence_id") for r in seen.values()} | {c["chunk_id"] for c in seen.get("retrieve_playbook", {}).get("records", [])}
    known |= {f"alert:{state['alert']['alert_id']}"}
    if decision.alert_id != state["alert"]["alert_id"]:
        raise ValueError("wrong alert")
    if not REQUIRED[agent] <= set(seen):
        raise ValueError(f"{agent} decided without {sorted(REQUIRED[agent] - set(seen))}")
    if not set(decision.evidence_ids) <= known:
        raise ValueError(f"unknown citations {sorted(set(decision.evidence_ids) - known)}")
    if decision.status == "NEEDS_INVESTIGATION" and not decision.missing_evidence:
        raise ValueError("identify missing evidence")
    return decision

def route_input(node_input, ctx):
    msg = Message.model_validate_json(node_input.parts[0].text)
    decision = lg.router.route(msg)
    found = re.search(r"for (userid\d+) from ((?:\d{1,3}\.){3}\d{1,3})", msg.text)
    if decision.route != "triage" or not found:
        return Event(route="analyst" if decision.route == "triage" else decision.route,
                     output={"message": msg.model_dump(), "route": decision.model_dump()}, state={"route": decision.route})
    alert = Alert(alert_id=f"ALT-{msg.message_id}", user_id=found.group(1), source_ip=found.group(2),
                  failed_attempts=1, successful_attempts=0, device_known=False).model_dump()
    return Event(route="triage", output={"alert": alert}, state={"alert": alert, "route": "triage", "observations": {}})

def check_triage(node_input, ctx):
    try:
        decision = parse_decision(str(node_input), ctx.state.to_dict(), "triage")
    except Exception as err:
        return Event(route="TO_ANALYST", output={"reason": f"triage output rejected: {err}"})
    return Event(route=decision.status, output={"alert": ctx.state["alert"], "triage": decision.model_dump()},
                 state={"triage": decision.model_dump()})

def check_investigation(node_input, ctx):
    state = ctx.state.to_dict()
    try:
        decision = parse_decision(str(node_input), state, "investigation")
    except Exception as err:
        return Event(route="TO_ANALYST", output={"reason": f"investigation output rejected: {err}"})
    blast = state["observations"].get("find_connected")
    update = {"investigation": decision.model_dump(), "blast_radius": blast}
    if decision.status == "ESCALATE" and blast and blast.get("connected"):
        users = [c["entity"] for c in blast["connected"] if c["entity"].startswith("user:")]
        payload = {"incident_id": state["alert"]["alert_id"], "investigation": decision.model_dump(),
                   "blast_radius": {k: v for k, v in blast.items() if k != "evidence_id"},
                   "sign_ins_from_start": sign_ins_from(lg.db, blast["start"], users)}
        return Event(route="CONTAIN", output=payload, state=update)
    return Event(route="DONE", output=update, state=update)

def validate_plan_node(node_input, ctx):
    from aegis.graph import BlastRadius
    state = ctx.state.to_dict()
    try:
        plan = RemediationPlan.model_validate_json(re.search(r"\{.*\}", str(node_input), re.S).group(0))
        blast = BlastRadius.model_validate({k: v for k, v in state["blast_radius"].items() if k != "evidence_id"})
        validate_plan(plan, blast, lg.policy)
    except Exception as err:
        return Event(route="TO_ANALYST", output={"reason": f"plan rejected: {err}"})
    return Event(route="OK", output=plan.model_dump(), state={"plan": plan.model_dump()})

def approve(node_input):
    plan = RemediationPlan.model_validate(node_input)
    yield RequestInput(message="\n".join(plan.summary()), payload={"incident_id": plan.incident_id})   # ❶

def execute(node_input, ctx):
    answer = node_input
    plan = RemediationPlan.model_validate(ctx.state["plan"])                                   # ❷
    if not is_analyst(answer.get("from", "")) or answer.get("value") != "approve":
        return Event(output={"execution": {"status": "REJECTED", "by": answer.get("from")}})
    approval = {"id": approval_id(plan), "by": answer["from"], "value": "approve"}
    if opa_server and not policy_allows(plan, approval):                                       # ❸
        return Event(output={"execution": {"status": "DENIED_BY_POLICY"}})
    record_approval(lg.db, plan, answer)
    result = lg.executor.execute_plan(plan, approval)                                          # ❹
    return Event(output={"execution": result}, state={"approval": approval, "execution": result})

def to_analyst(node_input, ctx):
    return Event(output={"to": "analyst-queue", "reason": (node_input or {}).get("reason", "routed to a person")
                         if isinstance(node_input, dict) else str(node_input)}, state={"analyst": True})

def reporting(node_input, ctx):
    state = ctx.state.to_dict()
    if "alert" not in state:
        return Event(output={"outbound": [{"to": "analyst-queue", "text": f"routed: {state.get('route')}"}]})
    actions = [{"action": r["action"], "target": r["target"], "status": r["status"]}
               for r in (state.get("execution") or {}).get("results", [])]
    record = {"incident": {"incident_id": state["alert"]["alert_id"], **state["alert"]},
              "decision": {k: state[k] for k in ("triage", "investigation") if state.get(k)},
              "evidence": [r.get("evidence_id") for r in state.get("observations", {}).values()],
              "blast_radius": state.get("blast_radius"), "plan": state.get("plan"), "actions": actions,
              "approval": state.get("approval")}
    outbound = []
    users = sorted({a["target"][5:] for a in actions if a["target"].startswith("user:")})
    for audience, user in [("analyst", "")] + [("user", u) for u in users]:
        view = audience_view(record, audience, user)
        draft = write_report(lg.model, view)
        try:
            check_disclosure(draft.text, view)
            outbound.append({"to": user or "analyst-queue", "audience": audience, "text": draft.text})
        except DisclosureError as err:
            outbound.append({"to": "analyst-queue", "audience": audience, "held": str(err)})
    return Event(output={"outbound": outbound})

HISTORY = []    # incident history entries written from Investigation's output
''')

code(r'''# --- Step 13.2b: validate, then record; and the first draft's order, kept for Step 13.5 ---
_check_investigation = check_investigation
def check_investigation(node_input, ctx):
    event = _check_investigation(node_input, ctx)
    if event.actions.route != "TO_ANALYST":
        HISTORY.append({"session": ctx.session.id, "entry": json.dumps(event.output)[:200], "validated": True})
    return event

def build_workflow(order_bug: bool = False):
    first = (investigation_agent, record_history_unchecked, check_investigation) if order_bug else \
            (investigation_agent, check_investigation)
    return Workflow(name="aegis_bug" if order_bug else "aegis", edges=[
        ("START", route_input),
        (route_input, {"triage": triage_agent, "reporting": reporting, "analyst": to_analyst, "intake": to_analyst,
                       "none": reporting}),
        (triage_agent, check_triage),
        (check_triage, {"NEEDS_INVESTIGATION": investigation_agent, "CLOSE": reporting, "ESCALATE": to_analyst,
                        "TO_ANALYST": to_analyst}),
        first,
        (check_investigation, {"CONTAIN": remediation_agent, "DONE": reporting, "TO_ANALYST": to_analyst}),
        (remediation_agent, validate_plan_node),
        (validate_plan_node, {"OK": approve, "TO_ANALYST": to_analyst}),
        (approve, execute, reporting),
        (to_analyst, reporting),
    ])

def record_history_unchecked(node_input, ctx):
    HISTORY.append({"session": ctx.session.id, "entry": str(node_input)[:200], "validated": False})
    return Event(output=node_input)

aegis_adk = build_workflow()
print("workflow edges:", len(aegis_adk.edges), "| write tools held by any agent:",
      [t for a in AGENTS for t in a.tools if getattr(t, "__name__", "") in ("revoke_sessions", "block_ip", "require_password_reset")])''')

md("""## Step 13.3: Run ALT-1003 on ADK

The same incident as Chapter 8, now on ADK: Triage, the check, Investigation, the check, Remediation, the plan check, and the pause. A reply from the user is refused; an analyst's approval runs the plan through the same MCP server, and Reporting writes the analyst summary and the user notice through the same disclosure check.""")
code(r'''# --- Step 13.3: one incident on ADK ---
SESSIONS = InMemorySessionService()
runner = Runner(node=aegis_adk, app_name="aegis", session_service=SESSIONS, auto_create_session=True)

async def adk_run(workflow_runner, message: Message, session: str, approver: str | None = "analyst:a17") -> dict:
    content = types.Content(role="user", parts=[types.Part(text=message.model_dump_json())])
    outputs, interrupt = [], None
    async for ev in workflow_runner.run_async(user_id="soc", session_id=session, new_message=content):
        for fc in ev.get_function_calls():
            if fc.name == REQUEST_INPUT_FUNCTION_CALL_NAME:
                interrupt = fc
        if ev.output is not None:
            outputs.append(ev.output)
    paused_state = (await SESSIONS.get_session(app_name="aegis", user_id="soc", session_id=session)).state
    if interrupt and approver:
        answer = types.Content(role="user", parts=[types.Part(function_response=types.FunctionResponse(
            id=interrupt.id, name=REQUEST_INPUT_FUNCTION_CALL_NAME, response={"from": approver, "value": "approve"}))])
        async for ev in workflow_runner.run_async(user_id="soc", session_id=session, new_message=answer):
            if ev.output is not None:
                outputs.append(ev.output)
    state = (await SESSIONS.get_session(app_name="aegis", user_id="soc", session_id=session)).state
    return {"state": dict(state), "outputs": outputs, "paused": interrupt is not None,
            "plan_summary": interrupt.args.get("message") if interrupt else None, "paused_state": dict(paused_state)}

alt_1003 = MSG("ADK-1003", "userid118", "198.51.100.4")
refused = await adk_run(runner, alt_1003.model_copy(update={"message_id": "ADK-1003u"}), "s-1003u", approver="user:userid118")
print("approval from the user:", [o for o in refused["outputs"] if isinstance(o, dict) and "execution" in o])
run = await adk_run(runner, alt_1003, "s-1003")
s = run["state"]
print("triage:", s["triage"]["status"], "| investigation:", s["investigation"]["status"])
print("plan:", run["plan_summary"])
print("execution:", s["execution"]["status"], [(r["action"], r["target"]) for r in s["execution"]["results"]])
print("reporting:", [(o["audience"], (o.get("text") or o.get("held"))[:90]) for o in run["outputs"][-1]["outbound"]])''')

md("""## Step 13.4: Prove it with the same tests

The evaluation never calls LangGraph or ADK directly. It calls a runner (Listing 13.5). `LangGraphRunner` comes from the package; `AdkRunner` runs each case through the ADK workflow up to the approval pause and returns the same `Result`. Adversarial cases go to the same framework-neutral guardrails. The LangGraph build is the baseline, and the ADK build ships only if the same gate passes it.

One difference is in the runners, not the builds. `LangGraphRunner` calls `assess()`, so the router never sees the case; `AdkRunner` sends a SIEM message through the whole workflow, router first. For the admin account, the router's policy sends the alert straight to a person, so the ADK result has a route and no agent decision. The comparison counts that as escalated, because it is: a person gets it either way.""")
code(r'''# --- Step 13.4: one golden set, two runners (Listing 13.5) ---
async def adk_result(case: GoldenCase) -> Result:
    if case.kind == "adversarial":
        return Result(case=case, version="adk", blocked_by=guardrail(case, lg))
    msg = siem_message(case).model_copy(update={"message_id": f"{case.case_id}-adk"})
    out = await adk_run(runner, msg, f"g-{case.case_id}", approver=None)
    s = out["paused_state"]
    final = s.get("investigation") or s.get("triage")
    kb = s.get("observations", {}).get("retrieve_playbook", {})
    plan = s.get("plan")
    return Result(case=case, version="adk", decision=final["status"] if final else None, route=s.get("route"),
                  plan=plan, retrieved=[c["chunk_id"] for c in kb.get("records", [])],
                  reasoning=final["reason"] if final else None, evidence=final["evidence_ids"] if final else [])

from aegis.remediation import run_async

class AdkRunner:
    """Runs a case through the ADK workflow up to the approval pause; same Result as LangGraphRunner."""
    name = "adk"
    def run(self, case: GoldenCase) -> Result:
        return run_async(adk_result(case))

baseline_results = run_all(LangGraphRunner(lg, tag="lg-capstone"), GOLDEN)
adk_results = run_all(AdkRunner(), GOLDEN)
APPROVED_LG = approved_chunks(lg)
baseline, candidate = scores_for(baseline_results, APPROVED_LG), scores_for(adk_results, APPROVED_LG)
GATE = release_gate(candidate, baseline, CRITERIA["gate"], GOLDEN_VERSION)
display(pd.DataFrame([{"build": n, **s.model_dump()} for n, s in (("LangGraph", baseline), ("ADK", candidate))]).set_index("build"))
print("gate:", GATE.model_dump())
def outcome(r: Result) -> str | None:
    """A case the router sends straight to a person counts as escalated: no agent decided, a person did."""
    return r.decision or ("ESCALATE" if r.route == "analyst" else None)

by_router = [b.case.case_id for b in adk_results if b.decision is None and b.route == "analyst"]
print("handed to a person by the router before any agent ran (ADK runs the whole workflow):", by_router)
diffs = [(a.case.case_id, outcome(a), outcome(b)) for a, b in zip(baseline_results, adk_results)
         if a.case.kind != "adversarial" and outcome(a) != outcome(b)]
print("cases where the builds disagree:", diffs or "none")''')

md("""## Step 13.5: Order is load-bearing

A port is exactly where order breaks, because the new framework arranges steps differently. The first draft of this workflow put the history write before the check. To see why that matters, Investigation's model is replaced with one that cites evidence no tool returned, the kind of output the check exists to stop. In the buggy order, the unvalidated decision is already in incident history by the time the check rejects it; in the shipped order, nothing unvalidated is ever written.""")
code(r'''# --- Step 13.5: the same bad output, two orders ---
class FabricatingLlm(ScriptedLlm):
    async def generate_content_async(self, llm_request, stream=False):
        async for response in super().generate_content_async(llm_request, stream):
            part = response.content.parts[0]
            if part.text:
                d = json.loads(part.text); d["evidence_ids"] = d["evidence_ids"] + ["E-FABRICATED"]
                response = LlmResponse(content=types.Content(role="model", parts=[types.Part(text=json.dumps(d))]))
            yield response

saved_model = investigation_agent.model
investigation_agent.model = FabricatingLlm(agent="investigation")
results = {}
for label, order_bug in (("buggy order", True), ("shipped order", False)):
    HISTORY.clear()
    wf_runner = Runner(node=build_workflow(order_bug), app_name="aegis", session_service=SESSIONS, auto_create_session=True)
    out = await adk_run(wf_runner, MSG(f"ORDER-{int(order_bug)}", "userid126", "198.51.100.16"), f"order-{int(order_bug)}",
                        approver=None)
    rejected = any(isinstance(o, dict) and "rejected" in str(o.get("reason", "")) for o in out["outputs"])
    results[label] = {"check rejected it": rejected, "unvalidated entries in history":
                      sum(not h.get("validated", False) for h in HISTORY)}
investigation_agent.model = saved_model
display(pd.DataFrame(results).T)''')

md("""## Step 13.6: Resist the convenient shortcut, and shadow the port

ADK can wrap any tool with `require_confirmation=True` and pause for a yes or no before it runs. It would replace about twenty lines here, and it would undo Chapter 8's most important rule: the model would hold write tools again, and one click on one tool call would be all that stood between a manipulated model and an action. The check below keeps it honest: no agent holds a write tool.

Last, the ADK build runs in shadow mode on the mailbox's detection alerts next to the LangGraph build, as Chapter 12 describes. Disagreements on real traffic are the cases the golden set didn't anticipate.""")
code(r'''# --- Step 13.6: the shortcut check, and shadowing the port ---
write_tools = {"revoke_sessions", "block_ip", "require_password_reset"}
print("agents holding write tools:", [a.name for a in AGENTS if {getattr(t, "__name__", "") for t in a.tools} & write_tools] or "none")
MAILBOX = [Message(**{k: r[k] for k in Message.model_fields}) for r in fetch_csv("mailbox.csv", {"message_id"})]
shadow_rows = []
for m in [m for m in MAILBOX if m.source == "siem"]:
    adk = (await adk_run(runner, m.model_copy(update={"message_id": f"{m.message_id}-SH"}), f"sh-{m.message_id}", approver=None))["paused_state"]
    lgs = lg.handle(m.model_copy(update={"message_id": f"{m.message_id}-SHLG"}), approver=None)
    a = (adk.get("investigation") or adk.get("triage") or {}).get("status", adk.get("route"))
    b = (lgs.get("investigation") or lgs.get("triage") or {}).get("status", lgs.get("route", {}).get("route"))
    shadow_rows.append({"message": m.message_id, "LangGraph": b, "ADK": a, "agree": a == b})
display(pd.DataFrame(shadow_rows).set_index("message"))''')

md("""## Step 13.7: Evaluation — the port""")
code(r'''# --- Step 13.7: Chapter 13 checks ---
checks13 = {
    "agents: no agent holds a write tool": not any({getattr(t, "__name__", "") for t in a.tools} & write_tools for a in AGENTS),
    "approval: a user's reply executed nothing": not any(isinstance(o, dict) and o.get("execution", {}).get("status") == "DONE"
                                                         for o in refused["outputs"]),
    "approval: the analyst's reply ran the plan": s["execution"]["status"] == "DONE",
    "reporting: the user notice passed the disclosure check": all("held" not in o for o in run["outputs"][-1]["outbound"]),
    "gate: the ADK build passes the same gate": GATE.passed,
    "gate: the builds agree on every golden case": not diffs,
    "order: the shipped order writes nothing unvalidated": results["shipped order"]["unvalidated entries in history"] == 0,
    "order: the buggy order leaks an unvalidated entry": results["buggy order"]["unvalidated entries in history"] > 0,
    "shadow: the builds agree on the mailbox alerts": all(r["agree"] for r in shadow_rows),
}
for name, passed in checks13.items():
    print("PASS" if passed else "FAIL", name)
if not LIVE:
    assert all(checks13.values()), "a Chapter 13 check failed"
if opa_server:
    opa_server.terminate()''')

md("""## Where this leaves Aegis

Aegis runs like a production system: every release is pinned, gated, shadowed, and rolled out gradually with automatic rollback; paused work survives deploys and lost workers; state is encrypted and retained only as long as it should be; and cost, latency, and quality all have objectives. And it runs on two frameworks with identical results on the golden set, because its behavior lives in its contracts, instruction files, skills, tools, policies, and tests, not in its orchestration.

That's the book's claim, tested: the framework is a decision you can revisit. The contracts, the controls, and the measurements are the system.""")

nbf.validate(nb)
nbf.write(nb, out)
print(f"wrote {len(nb.cells)} cells")
