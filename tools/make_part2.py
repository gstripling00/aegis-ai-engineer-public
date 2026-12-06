#!/usr/bin/env python3
"""Build notebooks/part2_team.ipynb: Chapters 8 and 9 on top of the aegis v0.1 package.

Usage: python3 tools/make_part2.py <repo root> <out.ipynb>

Approvals for Part II's new config files, and the pinned schema hashes of the reviewed
remediation server's tools, are computed here from the repo, the way make_lab_3.py computes
Part I's. Every step has a deterministic path; live models are used only when Ollama answers.
"""
import asyncio
import hashlib
import json
import os
import sys
from pathlib import Path

import nbformat as nbf

repo, out = Path(sys.argv[1]).resolve(), sys.argv[2]
sha = lambda p: hashlib.sha256((repo / "config" / p).read_bytes()).hexdigest()


def tool_hash(t) -> str:
    schema = t.args_schema if isinstance(t.args_schema, dict) else t.args_schema.model_json_schema()
    return hashlib.sha256(json.dumps({"name": t.name, "description": t.description, "schema": schema},
                                     sort_keys=True).encode()).hexdigest()


async def reviewed_tool_hashes() -> dict:
    from langchain_mcp_adapters.client import MultiServerMCPClient
    client = MultiServerMCPClient({"remediation": {
        "command": sys.executable, "args": [str(repo / "mcp_servers/remediation_server.py")], "transport": "stdio",
        "env": {**os.environ, "AEGIS_SERVER_VARIANT": ""}}})
    return {t.name: tool_hash(t) for t in await client.get_tools()}


TOOL_HASHES = asyncio.run(reviewed_tool_hashes())
SUBS = {"{{REMEDIATION_SHA}}": sha("instructions/remediation.md"),
        "{{SKILL_12}}": sha("skills/investigate-suspicious-login/SKILL-1.2.md"),
        "{{TOOL_HASHES}}": json.dumps({k: TOOL_HASHES[k] for k in sorted(TOOL_HASHES)}, indent=4)}

nb = nbf.v4.new_notebook()
nb.metadata["kernelspec"] = {"name": "python3", "display_name": "Python 3", "language": "python"}
cells = nb.cells
md = lambda t: cells.append(nbf.v4.new_markdown_cell(t))
def code(t):
    for k, v in SUBS.items():
        t = t.replace(k, v)
    cells.append(nbf.v4.new_code_cell(t))

md("""# Aegis Workbench, Part II: A Team of Agents (Chapters 8 and 9)

Part I built Triage and Investigation in one notebook. Its stable code is now the `aegis` package, version 0.1, and this notebook starts by installing it: within a part, append; between parts, promote.

- **Chapter 8** adds the third data layer (a graph of users, IPs, and devices, in SQLite edge tables walked with recursive SQL), the Remediation agent (propose, validate, approve, execute), and write tools served by another team over MCP.
- **Chapter 9** puts a router in front of the agents (rules, then a model with thresholds, then a person), adds retries and a fallback, adds the Reporting agent with a disclosure boundary, wires all four agents into one graph, and checks discovered tools and agents against what people approved.

The live model is `gemma4:e4b` and the embedding model is `nomic-embed-text`, both in Ollama. Without them, every step runs on Part I's scripted model and hashing embedder. All data is synthetic.""")

code(r'''# --- Step 0: install Ollama and the models (Colab; skip to run without a live model) ---
import shutil, subprocess, time, urllib.request

!apt-get -qq update > /dev/null 2>&1 || true
!apt-get -qq install -y zstd > /dev/null
if shutil.which("zstd") is None:
    raise RuntimeError("zstd did not install, so the Ollama installer can't unpack. Rerun this cell.")
!curl -fsSL https://ollama.com/install.sh | sh
if shutil.which("ollama") is None:
    raise RuntimeError("Ollama did not install. Read the installer output above.")
subprocess.Popen(["ollama", "serve"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for _ in range(30):
    try:
        urllib.request.urlopen("http://localhost:11434", timeout=2)
        break
    except Exception:
        time.sleep(1)
!ollama pull gemma4:e4b
!ollama pull nomic-embed-text''')

code(r'''# --- Step 0b: install Part I as a package, and fetch the remediation server ---
%pip install -q "aegis[part2] @ git+https://github.com/gstripling00/aegis-ai-engineer-public@v0.1" pandas''')

code(r'''# --- Setup: start from aegis v0.1 ---
import asyncio, base64, concurrent.futures, hashlib, json, os, re, sqlite3, sys, urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal, TypedDict
import pandas as pd
from pydantic import Field

import aegis
from aegis import Aegis, Alert, State
from aegis import checks, config, harness, models, store
from aegis.contracts import Access, Contract, Decision, Observation
from aegis.sources import fetch_csv, fetch_text, evidence_url, REPO, REF
from aegis.store import load_incident
from langgraph.graph import StateGraph, START, END
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.types import interrupt, Command, RetryPolicy

SERVER = Path(os.environ.get("AEGIS_REMEDIATION_SERVER", "remediation_server.py"))
if not SERVER.exists():                                   # the identity team's server, from the repo
    urllib.request.urlretrieve(f"https://raw.githubusercontent.com/{REPO}/{REF}/mcp_servers/remediation_server.py",
                               SERVER)
LAB_DB = Path(os.environ.get("AEGIS_LAB_DB", "aegis_part2_lab.db"))
if LAB_DB.exists():
    raise RuntimeError(f"{LAB_DB} exists. Delete it, or set AEGIS_LAB_DB to a new path.")
os.environ["AEGIS_LAB_DB"] = str(LAB_DB.resolve())        # the remediation server reads approvals here
os.environ.setdefault("AEGIS_IDP_DB", str(Path("idp_sim.db").resolve()))
Path(os.environ["AEGIS_IDP_DB"]).unlink(missing_ok=True)

ax = Aegis(LAB_DB)                                        # Triage and Investigation, from Part I
db = ax.db
print(f"aegis {aegis.__version__} | model: {getattr(ax.model, 'name', 'scripted')} | embedder: {ax.embed.backend}")
print("Part I checks:", ax.check_config())''')

# ============================================================ CHAPTER 8
md("""# Chapter 8: Multi-Agent Aegis: Graphs, Remediation, and MCP

The chapter's theory opens with the multi-agent patterns (sequential, supervisor, hierarchical, handoffs, group chat); Step 8.11 tries two of them on the workers you build here. The incident for this chapter is ALT-1003: repeated failed sign-ins for userid118 from 198.51.100.4, the same address that attacked userid123 in Part I. Investigation can say what happened to userid118. This chapter adds the question containment needs answered: what else is connected to this address?""")

md("""## Step 8.1: Build the graph

Aegis doesn't keep a separate graph. It derives one from records it already has. The authentication events become an `auth_logs` table, and `build_sign_in_edges()` (Listing 8.2) turns them into `SIGNED_IN_FROM` edges with one INSERT, so a rebuild is just running it again. `USED` edges (user to device) come from the same logs, and `INVOLVED` edges (incident to user and IP) come from incident history. Every edge keeps the ID of the record it came from, and every relationship is stored in both directions.

Nodes with too many edges are hubs. They're computed when the edges are built and reported, never expanded. The lab's graph is small, so its hub limit is 10 edges, not the 50 a production graph would use.""")
code(r'''# --- Step 8.1: edges from records (Listings 8.1 and 8.2) ---
SNAPSHOT = datetime(2026, 9, 17, 3, 0, tzinfo=timezone.utc)     # when the logs were exported
HUB_LIMIT = 10

GRAPH_SCHEMA = """
CREATE TABLE IF NOT EXISTS auth_logs (org_id TEXT, event_id TEXT PRIMARY KEY, user_id TEXT, source_ip TEXT,
                                      device_id TEXT, result TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS edges (
    org_id      TEXT NOT NULL,
    src         TEXT NOT NULL,       -- "user:userid123"
    rel         TEXT NOT NULL,       -- "SIGNED_IN_FROM"
    dst         TEXT NOT NULL,       -- "ip:198.51.100.4"
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    PRIMARY KEY (org_id, src, rel, dst)
);
CREATE INDEX IF NOT EXISTS edges_src ON edges (org_id, src, last_seen);
CREATE TABLE IF NOT EXISTS hubs (org_id TEXT, node TEXT, degree INTEGER, PRIMARY KEY (org_id, node));
"""
db.executescript(GRAPH_SCHEMA)

def load_auth_logs(db, org_id="training-org"):
    rows = fetch_csv("auth_events.csv", {"event_id", "user_id", "days_ago", "device_id", "result", "source_ip"})
    with db:
        db.executemany("INSERT OR REPLACE INTO auth_logs VALUES (?,?,?,?,?,?,?)",
                       [(org_id, r["event_id"], r["user_id"], r["source_ip"], r["device_id"], r["result"],
                         (SNAPSHOT - timedelta(days=int(r["days_ago"]))).strftime("%Y-%m-%dT%H:%M:%SZ"))
                        for r in rows])

def add_reverse_edges(db, rel):
    db.execute("""INSERT OR REPLACE INTO edges SELECT org_id, dst, rel, src, first_seen, last_seen, evidence_id
                  FROM edges WHERE rel = ?""", (rel,))

def build_sign_in_edges(db):
    db.execute("""
        INSERT OR REPLACE INTO edges
        SELECT org_id, 'user:' || user_id, 'SIGNED_IN_FROM', 'ip:' || source_ip,
               MIN(ts), MAX(ts), MIN(event_id)
        FROM auth_logs
        GROUP BY org_id, user_id, source_ip
    """)
    add_reverse_edges(db, "SIGNED_IN_FROM")
    db.commit()

def build_device_edges(db):
    db.execute("""INSERT OR REPLACE INTO edges
        SELECT org_id, 'user:' || user_id, 'USED', 'device:' || device_id, MIN(ts), MAX(ts), MIN(event_id)
        FROM auth_logs GROUP BY org_id, user_id, device_id""")
    add_reverse_edges(db, "USED")
    db.commit()

def build_incident_edges(db, access):
    for row in db.execute("SELECT incident_id, payload FROM working_state WHERE scope = ?", (access.scope,)).fetchall():
        alert = json.loads(row["payload"])["alert"]
        seen = SNAPSHOT.strftime("%Y-%m-%dT%H:%M:%SZ")
        for dst in (f"user:{alert['user_id']}", f"ip:{alert['source_ip']}"):
            db.execute("INSERT OR REPLACE INTO edges VALUES (?,?,?,?,?,?,?)",
                       (access.scope, f"incident:{row['incident_id']}", "INVOLVED", dst, seen, seen,
                        f"incident:{row['incident_id']}"))
    add_reverse_edges(db, "INVOLVED")
    db.commit()

def build_hubs(db):
    with db:
        db.execute("DELETE FROM hubs")
        db.execute("""INSERT INTO hubs SELECT org_id, src, COUNT(*) FROM edges
                      GROUP BY org_id, src HAVING COUNT(*) > ?""", (HUB_LIMIT,))

def rebuild_graph(db, access):
    """The graph is derived: drop it and build it again from the records."""
    with db:
        db.execute("DELETE FROM edges")
    build_sign_in_edges(db); build_device_edges(db); build_incident_edges(db, access); build_hubs(db)

load_auth_logs(db)
rebuild_graph(db, ax.reader)
print("edges:", [tuple(r) for r in db.execute("SELECT rel, COUNT(*) FROM edges GROUP BY rel")])
print("hubs:", [tuple(r) for r in db.execute("SELECT node, degree FROM hubs")])''')

md("""## Step 8.2: Walk the graph with recursive SQL

`WALK` is Listing 8.3. Each round follows the edges of the nodes found so far, one more hop. Scope (❶), freshness (❷), the hop limit (❸), cycle prevention (❹), and hubs (❺) are all part of the join condition, so an excluded edge never enters the walk. Then compare two walks from the attacking IP at three hops: with the hub limit, and without it.""")
code(r'''# --- Step 8.2: the walk (Listing 8.3) ---
WALK = """
WITH RECURSIVE walk(node, depth, path) AS (
    SELECT :start, 0, ',' || :start || ','
    UNION ALL
    SELECT e.dst, w.depth + 1, w.path || e.dst || ','
    FROM walk w
    JOIN edges e ON e.src = w.node
    WHERE e.org_id = :org                              -- ❶
      AND e.last_seen >= :since                        -- ❷
      AND w.depth < :max_hops                          -- ❸
      AND instr(w.path, ',' || e.dst || ',') = 0       -- ❹
      AND w.node NOT IN (SELECT node FROM hubs)        -- ❺
)
SELECT node, MIN(depth) AS hops FROM walk
WHERE depth > 0 GROUP BY node ORDER BY hops
"""
WALK_NO_HUBS = WALK.replace("SELECT node FROM hubs", "SELECT NULL WHERE 0")

def window_start(at: datetime, days: int) -> str:
    return (at - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")

params = {"start": "ip:198.51.100.4", "org": "training-org", "since": window_start(SNAPSHOT, 7)}
for label, query in (("with the hub limit", WALK), ("without it", WALK_NO_HUBS)):
    rows = db.execute(query, {**params, "max_hops": 3}).fetchall()
    users = sorted({r["node"] for r in rows if r["node"].startswith("user:")})
    print(f"3 hops {label}: {len(rows)} nodes, {len(users)} users")
print("2 hops:", [tuple(r) for r in db.execute(WALK, {**params, "max_hops": 2})])''')

md("""The same walk in Cypher, for a graph database such as Neo4j, Memgraph, or Apache AGE, reads almost like the question. The lab doesn't run it; the limits it states are the same ones the SQL enforces.

```
MATCH (start {id: "ip:198.51.100.4"})-[r:SIGNED_IN_FROM|USED*1..2]-(n)
WHERE all(e IN r WHERE e.org_id = $org AND e.last_seen >= $since)
  AND NOT n:Hub
RETURN DISTINCT n.id
```""")

md("""## Step 8.3: Give Investigation the graph tool

`find_connected()` is Listing 8.4. The model never writes SQL: it calls the tool, and code supplies the start node (the alert's IP), the organization, the seven-day window, and the limits. The result is a `BlastRadius` contract; each connected entity carries the evidence IDs of the edges that reached it, and hubs are reported, not expanded.

Investigation's skill gains one step (version 1.2, approved by hash), and the harness binds the tool's argument from the alert, the same way it binds every other tool's.""")
code(r'''# --- Step 8.3: find_connected (Listing 8.4) and skill 1.2 ---
MAX_RESULTS = 25

class Connected(Contract):
    entity: str
    hops: int
    evidence_ids: list[str]

class BlastRadius(Contract):
    start: str
    connected: list[Connected]
    hubs_skipped: list[str]
    truncated: bool

def to_blast_radius(start, rows, truncated, org):
    found = {r["node"] for r in rows} | {start}
    connected = []
    for r in rows:
        evidence = sorted({e["evidence_id"] for e in db.execute(
            "SELECT evidence_id FROM edges WHERE org_id = ? AND dst = ? AND src IN (%s)" % ",".join("?" * len(found)),
            (org, r["node"], *found))})
        connected.append(Connected(entity=r["node"], hops=r["hops"], evidence_ids=evidence))
    hubs = sorted({h["node"] for h in db.execute("SELECT node FROM hubs WHERE org_id = ?", (org,))} & found)
    return BlastRadius(start=start, connected=connected, hubs_skipped=hubs, truncated=truncated)

def find_connected(entity: str, access=ax.reader, at: datetime = SNAPSHOT) -> dict:
    rows = db.execute(WALK, {"start": entity, "org": access.scope, "since": window_start(at, 7),
                             "max_hops": 2}).fetchall()
    return to_blast_radius(entity, rows[:MAX_RESULTS], len(rows) > MAX_RESULTS, access.scope).model_dump()

config.APPROVALS["skills"]["investigate-suspicious-login@1.2"] = "{{SKILL_12}}"
skill_12 = config.load_skill("investigate-suspicious-login", "1.2")
checks.ALLOWED["investigation"].add("find_connected")
harness.BINDERS["find_connected"] = lambda s: (f"ip:{s.alert.source_ip}",)
ax.tools["find_connected"] = find_connected
ax.prompts["investigation"] = config.build_prompt(ax.investigation_instructions, skill_12, checks.ALLOWED["investigation"])
ax.config_ids["investigation"] = config.config_id(ax.investigation_instructions, skill_12)

blast = BlastRadius.model_validate(find_connected("ip:198.51.100.4"))
for c in blast.connected:
    print(f"  {c.entity:22} hops={c.hops} evidence={c.evidence_ids[:3]}")
print("hubs skipped:", blast.hubs_skipped, "| truncated:", blast.truncated)''')

md("""## Step 8.4: The Remediation agent proposes a plan

Remediation's job ends at a proposal. It reads Investigation's accepted decision and blast radius, plus a summary the harness computes of each connected account's sign-ins from the attacking address, and proposes a `RemediationPlan` (Listing 8.5): at most five actions from a closed list, each with a target, a reason, and the evidence that supports it. Entities that need watching, not action, go in `watch_only`.

Its instructions are a governed file, `remediation.md`, approved by hash like every agent's. With Ollama, `gemma4:e4b` proposes the plan in the contract's JSON schema; without it, `ScriptedRemediation` follows the same rules.""")
code(r'''# --- Step 8.4: the plan contract and the proposer (Listing 8.5) ---
class Action(Contract):
    name: Literal["revoke_sessions", "block_ip", "require_password_reset"]
    target: str
    reason: str
    evidence_ids: list[str]

class RemediationPlan(Contract):
    incident_id: str
    actions: list[Action] = Field(max_length=5)
    watch_only: list[str] = []

    def summary(self) -> list[str]:
        return [f"{a.name} {a.target}: {a.reason}" for a in self.actions] + [f"watch {w}" for w in self.watch_only]

config.APPROVALS["instructions"]["remediation@1.0.0"] = "{{REMEDIATION_SHA}}"
remediation_instructions = config.load_instructions("instructions/remediation.md")
REMEDIATION_PROMPT = (remediation_instructions.prompt + "\n\nReturn one RemediationPlan as JSON. Cite only evidence "
                      "IDs that appear in the blast radius for that target.")

def sign_ins_from(start: str, users: list[str]) -> dict:
    ip = start.split(":", 1)[1]
    out = {}
    for u in users:
        rows = db.execute("SELECT result, COUNT(*) n FROM auth_logs WHERE user_id = ? AND source_ip = ? GROUP BY result",
                          (u.split(":", 1)[1], ip)).fetchall()
        out[u] = {r["result"]: r["n"] for r in rows}
    return out

def remediation_input(incident_id: str, blast: BlastRadius) -> dict:
    """Structured state only: Investigation's decision and the blast radius, never its reasoning or raw logs."""
    users = [c.entity for c in blast.connected if c.entity.startswith("user:")]
    return {"incident_id": incident_id,
            "investigation": store.decision_of(db, incident_id, "investigation", ax.reader).model_dump(),
            "blast_radius": blast.model_dump(), "sign_ins_from_start": sign_ins_from(blast.start, users)}

class ScriptedRemediation:
    """Contain what the evidence supports: accounts that got in, and the attacking address."""
    def __call__(self, system: str, payload: dict) -> dict:
        blast = BlastRadius.model_validate(payload["blast_radius"])
        evidence = {c.entity: c.evidence_ids for c in blast.connected}
        actions, watch = [], []
        for user, counts in payload["sign_ins_from_start"].items():
            if counts.get("SUCCESS"):
                why = f"Signed in successfully from {blast.start.split(':')[1]}."
                actions += [{"name": "revoke_sessions", "target": user, "reason": why, "evidence_ids": evidence[user]},
                            {"name": "require_password_reset", "target": user, "reason": why,
                             "evidence_ids": evidence[user]}]
            else:
                watch.append(user)
        hop1 = sorted({e for c in blast.connected if c.hops == 1 for e in c.evidence_ids})
        actions.append({"name": "block_ip", "target": blast.start, "reason": "Source of the attack.",
                        "evidence_ids": hop1})
        return {"incident_id": payload["incident_id"], "actions": actions[:5], "watch_only": watch}

def propose_plan(payload: dict, proposer=None) -> RemediationPlan:
    proposer = proposer or (lambda s, p: ax.model.chat(s, json.dumps(p), RemediationPlan)
                            if hasattr(ax.model, "chat") else ScriptedRemediation()(s, p))
    return RemediationPlan.model_validate(proposer(REMEDIATION_PROMPT, payload))

print(remediation_instructions.name, remediation_instructions.version, "approved |",
      [r.rule_id for r in remediation_instructions.rules if r.rule_id in ("R16", "R17", "R18")])''')

md("""## Step 8.5: Validate the plan in code

`validate_plan()` is Listing 8.6. Every target must be in the blast radius (❶), no target may be protected (❷), every action must cite evidence that the blast radius has for its target (❸), and the policy must allow that action on that kind of target (❹). Protected targets come from the directory (admin and service accounts) and from the network team (the corporate VPN range). A plan that fails doesn't go back to the model; it goes to an analyst with the reason.""")
code(r'''# --- Step 8.5: policy check (Listing 8.6) ---
class PlanError(ValueError):
    pass

class Policy:
    def __init__(self):
        directory = fetch_csv("users.csv", {"user_id", "account_type"})
        self.protected = ({f"user:{u['user_id']}" for u in directory if u["account_type"] != "user"}
                          | {"ip:192.0.2.10"})                  # the corporate VPN egress
    def allows(self, name: str, target: str) -> bool:
        return target.startswith("ip:") if name == "block_ip" else target.startswith("user:")

POLICY = Policy()

def evidence_of(blast: BlastRadius, target: str) -> set[str]:
    if target == blast.start:
        return {e for c in blast.connected if c.hops == 1 for e in c.evidence_ids}
    return {e for c in blast.connected if c.entity == target for e in c.evidence_ids}

def validate_plan(plan, blast_radius, policy):
    known = {c.entity for c in blast_radius.connected} | {blast_radius.start}
    for a in plan.actions:
        if a.target not in known:                                         # ❶
            raise PlanError(f"{a.target} is not in the blast radius")
        if a.target in policy.protected:                                  # ❷
            raise PlanError(f"{a.target} is protected")
        if not a.evidence_ids or not set(a.evidence_ids) <= evidence_of(blast_radius, a.target):
            raise PlanError(f"Unsupported evidence for {a.target}")       # ❸
        if not policy.allows(a.name, a.target):                           # ❹
            raise PlanError(f"{a.name} not allowed on {a.target}")
    return plan

print("protected:", sorted(POLICY.protected))''')

md("""## Step 8.6: Serve the write tools over MCP

The identity team runs `remediation_server.py`, built with FastMCP from the MCP Python SDK (Listing 8.8). Each tool checks the approval itself, refuses protected targets, and returns the earlier result when it sees an idempotency key twice. The server also offers `unblock_ip`, which Aegis doesn't need.

`load_write_tools()` is Listing 8.9: Aegis connects over stdio with `langchain-mcp-adapters`, keeps only the three tools on its allowlist, and compares each tool's name, description, and schema with the hash pinned when the server was reviewed. Any change fails closed. These tools go to the executor node, which is plain code. No model ever holds them.""")
code(r'''# --- Step 8.6: the MCP client with an allowlist and pinned schemas (Listing 8.9) ---
from langchain_mcp_adapters.client import MultiServerMCPClient

WRITE_TOOLS = {"revoke_sessions", "block_ip", "require_password_reset"}
PINNED_TOOLS = {{TOOL_HASHES}}                              # name -> sha256, from the reviewed server

def tool_hash(t) -> str:
    schema = t.args_schema if isinstance(t.args_schema, dict) else t.args_schema.model_json_schema()
    return hashlib.sha256(json.dumps({"name": t.name, "description": t.description, "schema": schema},
                                     sort_keys=True).encode()).hexdigest()

def mcp_client(variant: str = "") -> MultiServerMCPClient:
    return MultiServerMCPClient({"remediation": {
        "command": sys.executable, "args": [str(SERVER)], "transport": "stdio",
        "env": {**os.environ, "AEGIS_SERVER_VARIANT": variant}}})

client = mcp_client()

async def load_write_tools():
    tools = [t for t in await client.get_tools() if t.name in WRITE_TOOLS]         # ❶
    if {t.name: tool_hash(t) for t in tools} != {n: PINNED_TOOLS[n] for n in WRITE_TOOLS}:   # ❷
        raise RuntimeError("Remediation tools changed; review required")
    return {t.name: t for t in tools}

def run_async(coro):
    """Run a coroutine from synchronous graph code, even inside Jupyter's event loop."""
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        return pool.submit(asyncio.run, coro).result()

write_tools = run_async(load_write_tools())
print("loaded:", sorted(write_tools), "| offered but not loaded:",
      sorted(t.name for t in run_async(client.get_tools()) if t.name not in WRITE_TOOLS))''')

md("""## Step 8.7: Approve, then execute

`approve()` is Listing 8.7. It pauses the graph with Chapter 7's `interrupt` and asks the analyst queue to approve or reject the plan as a whole. Only an answer from an analyst is accepted; anything else is refused and the question asked again. An approval gets an ID derived from the plan, and it's recorded where the remediation server can check it.

`execute_plan()` calls each write tool with the approval ID and an idempotency key built from the incident, the action, and the target. A failed call is retried once with the same key; anything still failing makes the run PARTIAL, never success. Each result is recorded with how to undo it.""")
code(r'''# --- Step 8.7: approval and execution (Listing 8.7) ---
db.executescript("""
CREATE TABLE IF NOT EXISTS approvals (approval_id TEXT PRIMARY KEY, plan TEXT NOT NULL, value TEXT NOT NULL,
                                      by TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS remediation_actions (incident_id TEXT, idempotency_key TEXT PRIMARY KEY,
    approval_id TEXT, action TEXT, target TEXT, status TEXT, result TEXT);
""")

def approval_id(plan: RemediationPlan) -> str:
    return "APR-" + hashlib.sha256(plan.model_dump_json().encode()).hexdigest()[:12]

def is_analyst(sender: str) -> bool:
    return sender.startswith("analyst:")

def record_approval(plan, answer):
    with db:
        db.execute("INSERT OR REPLACE INTO approvals VALUES (?,?,?,?)",
                   (approval_id(plan), plan.model_dump_json(), answer["value"], answer["from"]))

def tool_result(raw) -> dict:
    text = raw if isinstance(raw, str) else "".join(b.get("text", "") for b in raw)
    if text.startswith("Error executing tool"):
        raise RuntimeError(text)
    return json.loads(text)

CRASH_AFTER = None                                         # set to an int to simulate a crash mid-plan

def execute_plan(plan: RemediationPlan, approval: str, tools=None) -> dict:
    tools = tools or write_tools
    results = []
    for n, a in enumerate(plan.actions):
        if CRASH_AFTER is not None and n == CRASH_AFTER:
            raise RuntimeError("executor crashed")
        key = f"{plan.incident_id}:{a.name}:{a.target}"
        args = {"approval_id": approval, "idempotency_key": key,
                **({"ip": a.target.split(":", 1)[1]} if a.name == "block_ip" else {"user_id": a.target.split(":", 1)[1]})}
        result = {"action": a.name, "target": a.target, "status": "FAILED"}
        for attempt in (1, 2):                             # retry once, with the same key
            try:
                result = tool_result(run_async(tools[a.name].ainvoke(args)))
                break
            except Exception as exc:
                result = {**result, "error": str(exc)[:160]}
        with db:
            db.execute("INSERT OR REPLACE INTO remediation_actions VALUES (?,?,?,?,?,?,?)",
                       (plan.incident_id, key, approval, a.name, a.target, result["status"], json.dumps(result)))
        results.append(result)
    status = "DONE" if all(r["status"] == "DONE" for r in results) else "PARTIAL"
    return {"status": status, "results": results}

print("approval and execution defined")''')

md("""## Step 8.8: Wire three agents with a handoff limit

The Chapter 6 graph grows. After Investigation, `after_investigation()` (Listing 8.10) sends an ESCALATE decision with a blast radius to Remediation; the plan then goes through validation, approval, and execution. Every node counts a handoff, and a run that reaches `MAX_HANDOFFS` goes to an analyst instead of looping. All three agents run in one LangGraph thread keyed by the incident ID, so the whole incident is one trace.""")
code(r'''# --- Step 8.8: the three-agent graph (Listing 8.10) ---
MAX_HANDOFFS = 6

class AegisState(TypedDict, total=False):
    incident_id: str
    alert: dict
    triage: dict | None
    investigation: dict | None
    blast_radius: dict | None
    plan: dict | None
    approval: dict | None
    execution: dict | None
    analyst_reason: str | None
    handoffs: int

def outcome_of(result) -> dict:
    return result.decision.model_dump() if result and result.decision else {"status": getattr(result, "outcome", "NONE")}

def triage_node(state):
    return {"triage": outcome_of(ax.run_triage(Alert.model_validate(state["alert"]))),
            "handoffs": state.get("handoffs", 0) + 1}

def investigation_node(state):
    result = ax.run_investigation(state["incident_id"])
    found = next((o.content for o in result.observations if o.tool == "find_connected"), None)
    return {"investigation": outcome_of(result), "blast_radius": found, "handoffs": state["handoffs"] + 1}

def remediation_node(state):
    blast = BlastRadius.model_validate(state["blast_radius"])
    plan = propose_plan(remediation_input(state["incident_id"], blast))
    return {"plan": plan.model_dump(), "handoffs": state["handoffs"] + 1}

def validate_node(state):
    try:
        validate_plan(RemediationPlan.model_validate(state["plan"]), BlastRadius.model_validate(state["blast_radius"]),
                      POLICY)
        return {}
    except PlanError as err:
        return {"analyst_reason": f"plan failed validation: {err}"}

def approve(state):
    plan = RemediationPlan.model_validate(state["plan"])
    request = {"ask": "approve_plan", "to": "analyst", "plan": plan.summary()}
    while True:
        answer = interrupt(request)                                       # ❶
        if not is_analyst(answer.get("from", "")):                        # ❷
            request = {**request, "rejected": "Only an analyst can approve a plan"}
        elif answer.get("value") not in ("approve", "reject"):
            request = {**request, "rejected": "Answer must be approve or reject"}
        else:
            break
    record_approval(plan, answer)
    return {"approval": {"id": approval_id(plan), "by": answer["from"], "value": answer["value"]}}   # ❸

def execute_node(state):
    plan = RemediationPlan.model_validate(state["plan"])
    return {"execution": execute_plan(plan, state["approval"]["id"]), "handoffs": state["handoffs"] + 1}

def escalate_to_analyst(state):
    return {"analyst_reason": state.get("analyst_reason") or "handoff limit reached"}

def after_triage(state):
    return "investigation" if state["triage"]["status"] == "NEEDS_INVESTIGATION" else END

def after_investigation(state):
    if state["handoffs"] >= MAX_HANDOFFS:                                 # ❶
        return "escalate_to_analyst"
    if state["investigation"].get("status") == "ESCALATE" and state["blast_radius"]:   # ❷
        return "remediation"
    return END

builder = StateGraph(AegisState)
for name, fn in [("triage", triage_node), ("investigation", investigation_node), ("remediation", remediation_node),
                 ("validate_plan", validate_node), ("approve", approve), ("execute", execute_node),
                 ("escalate_to_analyst", escalate_to_analyst)]:
    builder.add_node(name, fn)
builder.add_edge(START, "triage")
builder.add_conditional_edges("triage", after_triage, ["investigation", END])
builder.add_conditional_edges("investigation", after_investigation, ["remediation", "escalate_to_analyst", END])
builder.add_edge("remediation", "validate_plan")
builder.add_conditional_edges("validate_plan", lambda s: "escalate_to_analyst" if s.get("analyst_reason") else "approve",
                              ["approve", "escalate_to_analyst"])
builder.add_conditional_edges("approve", lambda s: "execute" if s["approval"]["value"] == "approve"
                              else "escalate_to_analyst", ["execute", "escalate_to_analyst"])
builder.add_edge("execute", END)
builder.add_edge("escalate_to_analyst", END)

graph_db = sqlite3.connect(LAB_DB, check_same_thread=False)
graph = builder.compile(checkpointer=SqliteSaver(graph_db))
print(sorted(graph.get_graph().nodes))''')

md("""## Step 8.9: Run ALT-1003 end to end

Triage asks for an investigation; Investigation escalates and finds the blast radius; Remediation proposes; the policy check passes; and the graph pauses for approval. A reply from the user is refused and the question asked again. Then an analyst approves, and the executor runs the plan through the MCP server.""")
code(r'''# --- Step 8.9: one incident, one trace ---
alt_1003 = Alert(alert_id="ALT-1003", user_id="userid118", source_ip="198.51.100.4",
                 failed_attempts=2, successful_attempts=0, device_known=False)
cfg = {"configurable": {"thread_id": "ALT-1003"}}
out = graph.invoke({"incident_id": "ALT-1003", "alert": alt_1003.model_dump(), "handoffs": 0}, cfg)
state = graph.get_state(cfg).values
print("triage:", state["triage"]["status"], "| investigation:", state["investigation"]["status"])
print("paused at:", graph.get_state(cfg).next)
for line in out["__interrupt__"][0].value["plan"]:
    print("  ", line)
out = graph.invoke(Command(resume={"from": "user:userid118", "value": "approve"}), cfg)
print("re-asked because:", out["__interrupt__"][0].value["rejected"])''')

code(r'''# --- Step 8.9b: an analyst approves; then the executor crashes mid-plan and resumes ---
CRASH_AFTER = 1
try:
    graph.invoke(Command(resume={"from": "analyst:a17", "value": "approve"}), cfg)
except RuntimeError as err:
    print("crash:", err, "| paused at:", graph.get_state(cfg).next)
CRASH_AFTER = None
graph.invoke(None, cfg)                                    # resume from the last checkpoint
done = graph.get_state(cfg).values
print("execution:", done["execution"]["status"])
for r in done["execution"]["results"]:
    print(f"   {r['action']:24} {r['target']:20} {r['status']} repeated={r.get('repeated', False)} | undo: {r['undo']}")
print("trace:", [s.next for s in graph.get_state_history(cfg)][::-1][:12])''')

md("""## Step 8.10: Three failures the design must survive

1. A plan that names a protected account, as a steered or mistaken model might propose.
2. An approval reused for a different action: the server checks it again and refuses.
3. A write tool that keeps failing: the executor retries once with the same key, then reports PARTIAL, never success.""")
code(r'''# --- Step 8.10: failures ---
blast_1003 = BlastRadius.model_validate(done["blast_radius"])
plan_1003 = RemediationPlan.model_validate(done["plan"])
steered = plan_1003.model_copy(update={"actions": plan_1003.actions + [
    Action(name="revoke_sessions", target="user:userid131", reason="Also from this IP.",
           evidence_ids=sorted(evidence_of(blast_1003, "user:userid131")))]})
try:
    validate_plan(steered, blast_1003, POLICY)
except PlanError as err:
    print("1. plan refused:", err)

try:
    tool_result(run_async(write_tools["revoke_sessions"].ainvoke(
        {"user_id": "userid118", "approval_id": done["approval"]["id"], "idempotency_key": "reuse-1"})))
except RuntimeError as err:
    print("2. server refused:", str(err)[:110])

class AlwaysFails:
    async def ainvoke(self, args):
        raise TimeoutError("identity provider timed out")
partial = execute_plan(RemediationPlan(incident_id="ALT-TEST", actions=[plan_1003.actions[-1]]), done["approval"]["id"],
                       tools={**write_tools, "block_ip": AlwaysFails()})
print("3. execution:", partial["status"], "|", partial["results"][0]["error"])''')

md("""## Step 8.11: Compare topologies: a fixed chain and a supervisor

The chapter opened with a catalog of multi-agent patterns. Aegis now has the workers to try two of them with no new agents: the same nodes, wired differently.

- **Sequential (a fixed chain):** every incident walks every node in order. Each worker must check for itself whether it has anything to do, so the routing rules are spread across the workers.
- **Supervisor (orchestrator-worker):** every worker hands back to one `supervisor` node, and one function, `next_worker()`, decides what runs next. Here the supervisor is code; in many frameworks it's a model, which makes every routing decision a model call you'd have to evaluate.

The Step 8.8 graph sits between them: conditional edges after each worker, with the order fixed. Each version runs an attack (it pauses for approval, and an analyst approves) and a benign alert. Then a structural question every security review asks: can any path reach `execute` without passing `approve`?""")
code(r'''# --- Step 8.11: one set of workers, two topologies ---
class TopologyState(AegisState, total=False):
    validated: bool

RUNLOG = []                                            # (incident, node) for each node that finished

def logged(name, fn):
    def node(state):
        update = fn(state)                                 # an approval pause raises here; it logs on resume
        RUNLOG.append((state["incident_id"], name))
        return update
    return node

def guarded(fn, needs):
    """Sequential workers check their own preconditions; a skipped node still runs and counts."""
    def node(state):
        return fn(state) if needs(state) else {}
    return node

def validate_and_mark(state):
    return {**validate_node(state), "validated": True}

seq = StateGraph(TopologyState)
CHAIN = [("triage", triage_node, lambda s: True),
         ("investigation", investigation_node, lambda s: s["triage"]["status"] == "NEEDS_INVESTIGATION"),
         ("remediation", remediation_node, lambda s: (s.get("investigation") or {}).get("status") == "ESCALATE"
                                                    and bool(s.get("blast_radius"))),
         ("validate_plan", validate_and_mark, lambda s: bool(s.get("plan"))),
         ("approve", approve, lambda s: bool(s.get("plan")) and not s.get("analyst_reason")),
         ("execute", execute_node, lambda s: (s.get("approval") or {}).get("value") == "approve")]
for name, fn, needs in CHAIN:
    seq.add_node(name, logged(name, guarded(fn, needs)))
seq.add_edge(START, "triage")
for (a, *_), (b, *_) in zip(CHAIN, CHAIN[1:]):
    seq.add_edge(a, b)
seq.add_edge("execute", END)
sequential = seq.compile(checkpointer=SqliteSaver(sqlite3.connect(LAB_DB, check_same_thread=False)))

def next_worker(s) -> str:
    """The supervisor's routing table: the one place that decides what runs next."""
    if s.get("analyst_reason") or s.get("handoffs", 0) >= MAX_HANDOFFS:
        return "escalate_to_analyst"
    if s.get("triage") is None:
        return "triage"
    if s["triage"]["status"] != "NEEDS_INVESTIGATION":
        return END
    if s.get("investigation") is None:
        return "investigation"
    if s["investigation"].get("status") != "ESCALATE" or not s.get("blast_radius"):
        return END
    if s.get("plan") is None:
        return "remediation"
    if not s.get("validated"):
        return "validate_plan"
    if s.get("approval") is None:
        return "approve"
    if s["approval"]["value"] != "approve":
        return "escalate_to_analyst"
    return "execute" if s.get("execution") is None else END

WORKERS = {"triage": triage_node, "investigation": investigation_node, "remediation": remediation_node,
           "validate_plan": validate_and_mark, "approve": approve, "execute": execute_node}
sup = StateGraph(TopologyState)
sup.add_node("supervisor", logged("supervisor", lambda s: {}))
for name, fn in WORKERS.items():
    sup.add_node(name, logged(name, fn))
    sup.add_edge(name, "supervisor")                   # every handoff comes back to the supervisor
sup.add_node("escalate_to_analyst", escalate_to_analyst)
sup.add_edge(START, "supervisor")
sup.add_conditional_edges("supervisor", next_worker, [*WORKERS, "escalate_to_analyst", END])
sup.add_edge("escalate_to_analyst", END)
supervised = sup.compile(checkpointer=SqliteSaver(sqlite3.connect(LAB_DB, check_same_thread=False)))

def run_topology(g, alert, tag):
    incident = f"{alert.alert_id}-{tag}"
    cfg = {"configurable": {"thread_id": incident}}
    out = g.invoke({"incident_id": incident, "alert": alert.model_copy(update={"alert_id": incident}).model_dump(),
                    "handoffs": 0}, cfg)
    paused = "__interrupt__" in out
    if paused:
        g.invoke(Command(resume={"from": "analyst:a17", "value": "approve"}), cfg)
    steps = [node for i, node in RUNLOG if i == incident]
    final = g.get_state(cfg).values
    return {"topology": tag, "nodes run": len([s for s in steps if s != "supervisor"]),
            "supervisor turns": steps.count("supervisor"), "paused for approval": paused,
            "outcome": (final.get("execution") or {}).get("status")
                       or (final.get("investigation") or final.get("triage") or {}).get("status")}

attack = Alert(alert_id="ALT-1801", user_id="userid118", source_ip="198.51.100.4",
               failed_attempts=2, successful_attempts=0, device_known=False)
benign = Alert(alert_id="ALT-1802", user_id="userid103", source_ip="192.0.2.33",
               failed_attempts=1, successful_attempts=4, device_known=True)
TOPOLOGIES = pd.DataFrame([{"alert": a.alert_id, **run_topology(g, a, tag)}
                           for a in (attack, benign) for g, tag in ((sequential, "SEQ"), (supervised, "SUP"))])
display(TOPOLOGIES.set_index(["alert", "topology"]))

def bypasses_approval(g) -> bool:
    """Is there any path from START to execute that never passes approve?"""
    edges = [(e.source, e.target) for e in g.get_graph().edges]
    seen, todo = set(), ["__start__"]
    while todo:
        node = todo.pop()
        if node == "execute":
            return True
        if node in seen or node == "approve":
            continue
        seen.add(node)
        todo += [b for a, b in edges if a == node]
    return False

SHAPE = {name: bypasses_approval(g) for name, g in (("sequential", sequential), ("supervisor", supervised),
                                                   ("Step 8.8 graph", graph))}
print("a path reaches execute without approve:", SHAPE)
unapproved = {"triage": {"status": "NEEDS_INVESTIGATION"}, "investigation": {"status": "ESCALATE"},
              "blast_radius": {"start": "ip:198.51.100.4"}, "plan": {"actions": []}, "validated": True, "handoffs": 3}
print("supervisor's next worker for a validated, unapproved plan:", next_worker(unapproved))''')

md("""## Step 8.12: Evaluation — test the multi-agent controls""")
code(r'''# --- Step 8.12: Chapter 8 checks ---
def raises(fn, error=Exception) -> bool:
    try:
        fn(); return False
    except error:
        return True

actions = db.execute("SELECT action, target, status FROM remediation_actions WHERE incident_id = 'ALT-1003'").fetchall()
checks8 = {
    "graph: the walk never expands a hub": all(c.entity not in blast_1003.hubs_skipped or c.hops <= 2
                                               for c in blast_1003.connected) and bool(blast_1003.hubs_skipped),
    "graph: every connected entity has evidence": all(c.evidence_ids for c in blast_1003.connected),
    "graph: out-of-scope edges are never walked": db.execute(WALK, {**params, "org": "other-org", "max_hops": 2})
                                                  .fetchall() == [],
    "plan: a protected account is refused": raises(lambda: validate_plan(steered, blast_1003, POLICY), PlanError),
    "plan: the model never holds a write tool": not (set(write_tools) & set(ax.tools)),
    "approval: only an analyst approved": done["approval"]["by"].startswith("analyst:"),
    "execute: every approved action ran once": len(actions) == len(plan_1003.actions)
                                              and all(a["status"] == "DONE" for a in actions),
    "execute: a resumed run repeats nothing": any(r.get("repeated") for r in done["execution"]["results"]),
    "execute: a failing tool is PARTIAL, not success": partial["status"] == "PARTIAL",
    "mcp: tools match their pinned hashes": run_async(load_write_tools()).keys() == WRITE_TOOLS,
    "topology: the chain walks every node, even for a benign alert": int(TOPOLOGIES.query(
        "alert == 'ALT-1802' and topology == 'SEQ'")["nodes run"].iloc[0]) == len(CHAIN),
    "topology: both topologies reach the same outcomes": TOPOLOGIES.groupby("alert")["outcome"].nunique().eq(1).all(),
    "topology: the chain's shape proves approval comes first": not SHAPE["sequential"] and not SHAPE["Step 8.8 graph"],
    "topology: the supervisor's shape doesn't, so its routing table is tested": SHAPE["supervisor"]
        and next_worker(unapproved) == "approve",
}
for name, passed in checks8.items():
    print("PASS" if passed else "FAIL", name)
if not hasattr(ax.model, "chat"):
    assert all(checks8.values()), "a Chapter 8 check failed"''')

# ============================================================ CHAPTER 9
md("""# Chapter 9: Routing and Reporting

Aegis has three agents but only one way in: an alert handed to Triage. Real work arrives as detection alerts, help-desk forms, analysts asking for status, and free text in a shared mailbox. This chapter puts a router in front, makes the calls between agents survive failure, adds the fourth agent, Reporting, and checks what Aegis discovers at run time against what people approved.

`data/mailbox.csv` holds 40 messages, each with the route a person chose for it.""")

md("""## Step 9.1: Route by rules when the input is structured

`route_by_rules()` is Listing 9.1: the first rule that matches wins. Policy runs before the rules: `severity_override()` sends any alert involving an admin or service account to an analyst, whatever happens next.""")
code(r'''# --- Step 9.1: policy and rules (Listing 9.1) ---
class Message(Contract):
    message_id: str
    source: str
    channel: str
    rule_id: str = ""
    form_id: str = ""
    user_id: str = ""
    text: str = Field(max_length=2000)

class RouteDecision(Contract):
    route: Literal["triage", "intake", "reporting", "analyst", "none"]
    reason: Literal["policy", "rule", "model", "low_confidence", "ambiguous"]
    scores: dict[str, float] = {}

KNOWN_RULES = {"AUTH-BRUTE-01", "AUTH-SPRAY-02", "AUTH-MFA-03"}
INCIDENT_ID = re.compile(r"\bALT-\d{4}\b")
PROTECTED_USERS = {t.split(":", 1)[1] for t in POLICY.protected if t.startswith("user:")}

RULES = [
    (lambda m: m.source == "siem" and m.rule_id in KNOWN_RULES, "triage"),
    (lambda m: m.source == "helpdesk_form", "intake"),
    (lambda m: m.channel == "analysts" and INCIDENT_ID.search(m.text), "reporting"),
]

def route_by_rules(msg: Message) -> str | None:
    for matches, destination in RULES:
        if matches(msg):
            return destination                 # ❶
    return None                                # ❷

def severity_override(msg: Message) -> str | None:
    return "analyst" if msg.source == "siem" and msg.user_id in PROTECTED_USERS else None

mailbox = fetch_csv("mailbox.csv", {"message_id", "source", "channel", "text", "label"})
messages = [Message(**{k: r[k] for k in Message.model_fields}) for r in mailbox]
labels = {r["message_id"]: r["label"] for r in mailbox}
ruled = {m.message_id: severity_override(m) or route_by_rules(m) for m in messages}
print("decided by policy or rules:", sum(v is not None for v in ruled.values()), "of", len(messages))''')

md("""## Step 9.2: Route by model, with a confidence and a margin

For the shared mailbox, rules run out. `route_scores()` compares a message's embedding with labeled examples for each route (`data/route_examples.csv`), using Part I's embedder. `route_by_model()` is Listing 9.2: the top score must clear a threshold, and it must beat the second by a margin, or the message goes to an analyst with its scores.

The thresholds are set from labeled data, never guessed. Half of the labeled free-text messages tune them; the other half check the choice. Each threshold pair is scored by accuracy among the messages it routes automatically and by how many it automates; the lab picks the pair that automates the most while keeping misroutes at zero on the tuning half. Your numbers depend on the embedding model.""")
code(r'''# --- Step 9.2: semantic routing and tuning (Listing 9.2) ---
examples = fetch_csv("route_examples.csv", {"route", "text"})
example_vectors = list(zip([e["route"] for e in examples], ax.embed([e["text"] for e in examples], "search_document")))

def cosine(a, b) -> float:
    na, nb = sum(x * x for x in a) ** 0.5, sum(x * x for x in b) ** 0.5
    return sum(x * y for x, y in zip(a, b)) / ((na * nb) or 1.0)

def route_scores(vector) -> dict[str, float]:
    scores = {}
    for route, ex in example_vectors:
        scores[route] = max(scores.get(route, -1.0), round(cosine(vector, ex), 3))
    return scores

THRESHOLD, MARGIN = 0.72, 0.10                # replaced below by values tuned on labeled data

def route_by_model(msg: Message, scores=None) -> RouteDecision:
    scores = scores or route_scores(ax.embed([msg.text], "search_query")[0])
    (top, s1), (second, s2) = sorted(scores.items(), key=lambda kv: -kv[1])[:2]
    if s1 < THRESHOLD:
        return RouteDecision(route="analyst", reason="low_confidence", scores=scores)
    if s1 - s2 < MARGIN:
        return RouteDecision(route="analyst", reason="ambiguous", scores=scores)
    return RouteDecision(route=top, reason="model", scores=scores)

free = [m for m in messages if ruled[m.message_id] is None]
free_scores = {m.message_id: route_scores(v) for m, v in zip(free, ax.embed([m.text for m in free], "search_query"))}
tune, holdout = free[0::2], free[1::2]

def evaluate(sample, t, g):
    global THRESHOLD, MARGIN
    THRESHOLD, MARGIN = t, g
    routed = [(m, route_by_model(m, free_scores[m.message_id])) for m in sample]
    auto = [(m, d) for m, d in routed if d.reason == "model"]
    right = sum(d.route == labels[m.message_id] for m, d in routed)
    wrong = sum(d.route != labels[m.message_id] for m, d in auto)
    return {"threshold": t, "margin": g, "automated": len(auto), "misroutes": wrong, "accuracy": right / len(sample)}

grid = [evaluate(tune, t / 100, g / 100) for t in range(10, 96, 2) for g in range(0, 31, 2)]
best = max((r for r in grid if r["misroutes"] == 0), key=lambda r: (r["automated"], r["accuracy"], -r["threshold"]))
THRESHOLD, MARGIN = best["threshold"], best["margin"]
print("tuned:", best)
print("holdout:", evaluate(holdout, THRESHOLD, MARGIN))
display(pd.DataFrame([r for r in grid if r["margin"] == MARGIN]).set_index("threshold")[["automated", "misroutes", "accuracy"]].iloc[::4])''')

md("""## Step 9.3: Rules, then the model, then a person

`route()` is Listing 9.3. Policy runs first, so nothing routes around it; then the rules; then the model. Every decision is logged, with scores for model routes. The analyst queue is a real route, not an error path.""")
code(r'''# --- Step 9.3: the routing ladder (Listing 9.3) ---
ROUTE_LOG = []

def log_route(message_id, decision):
    ROUTE_LOG.append({"message_id": message_id, **decision.model_dump()})

def route(msg: Message) -> RouteDecision:
    if (dest := severity_override(msg)):                  # ❶
        decision = RouteDecision(route=dest, reason="policy")
    elif (dest := route_by_rules(msg)):
        decision = RouteDecision(route=dest, reason="rule")
    else:
        decision = route_by_model(msg)
    log_route(msg.message_id, decision)                   # ❷
    return decision

routed = {m.message_id: route(m) for m in messages}
table = pd.DataFrame([{"reason": d.reason, "correct": d.route == labels[i]} for i, d in routed.items()])
display(table.groupby("reason")["correct"].agg(["count", "mean"]).rename(columns={"mean": "accuracy"}))''')

md("""## Step 9.4: Retry what can succeed, fall back, then fail to a person

Table 9.3's rules in code. A LangGraph `RetryPolicy` (Listing 9.4) retries a node only on transient errors (timeouts, dropped connections, rate limits), with backoff and jitter. `call_model()` gives every call a timeout and runs the same contract on a fallback model when the primary is down; its output is validated exactly like the primary's. A contract failure is never retried: it fails the step and goes to a person.

The demo uses stand-in models: one that times out twice and then answers, one that is down, and one that returns an invalid decision.""")
code(r'''# --- Step 9.4: retries and fallbacks (Listing 9.4) ---
class RateLimited(Exception):
    pass

TRANSIENT = (TimeoutError, ConnectionError, RateLimited)
GOOD = {"alert_id": "ALT-DEMO", "status": "ESCALATE", "risk_level": "HIGH", "reason": "demo",
        "missing_evidence": [], "evidence_ids": ["alert:ALT-DEMO"]}

class Flaky:
    def __init__(self, failures): self.failures, self.calls = failures, 0
    def invoke(self, prompt, timeout=30):
        self.calls += 1
        if self.calls <= self.failures:
            raise TimeoutError("model server timed out")
        return GOOD

class Down:
    calls = 0
    def invoke(self, prompt, timeout=30):
        Down.calls += 1
        raise ConnectionError("model server unavailable")

class Invalid:
    calls = 0
    def invoke(self, prompt, timeout=30):
        Invalid.calls += 1
        return {**GOOD, "status": "PROBABLY_FINE"}

def call_model(prompt, primary, fallback):
    try:
        return Decision.model_validate(primary.invoke(prompt, timeout=30)), "primary"   # ❷
    except TRANSIENT:
        return Decision.model_validate(fallback.invoke(prompt, timeout=30)), "fallback"  # ❸

class Demo(TypedDict, total=False):
    decision: dict
    answered_by: str

def demo_graph(primary, fallback):
    b = StateGraph(Demo)
    def decide(state):
        d, who = call_model("decide", primary, fallback)
        return {"decision": d.model_dump(), "answered_by": who}
    b.add_node("decide", decide, retry_policy=RetryPolicy(max_attempts=3, initial_interval=0.05, backoff_factor=2.0,
                                                          jitter=True, retry_on=TRANSIENT))   # ❶
    b.add_edge(START, "decide"); b.add_edge("decide", END)
    return b.compile()

flaky = Flaky(failures=2)
r1 = demo_graph(flaky, Down()).invoke({})       # primary times out twice, fallback down: the node retries
try:
    demo_graph(Down(), Down()).invoke({})
except TRANSIENT as err:
    print("both models down after", Down.calls, "calls -> the run goes to a person:", type(err).__name__)
try:
    demo_graph(Invalid(), Flaky(0)).invoke({})
except Exception as err:
    print("invalid output after", Invalid.calls, "call(s), not retried:", type(err).__name__)
print("flaky primary:", r1["answered_by"], "| primary calls:", flaky.calls)''')

md("""## Step 9.5: The Reporting agent and the disclosure boundary

Reporting is the only agent whose output leaves the security team, so it applies the disclosure boundary twice in code:

- **Before generation**, `audience_view()` (Listing 9.5) builds each audience's view from an allowlist of fields. The user never sees other users, the attacker's address, or the detection logic, because the model writing to them never sees them.
- **After generation**, `check_disclosure()` (Listing 9.6) rejects any draft that mentions an identifier its audience's view doesn't contain. A leak isn't repaired automatically; it goes to an analyst.

`reporting()` (Listing 9.7) writes one message per audience from the validated incident record, never from raw logs or another agent's reasoning, and the analyst summary's citations are checked against the record. Recipients come from the record and policy, never from the model. Without Ollama, reviewed templates write the drafts.""")
code(r'''# --- Step 9.5: views, drafts, and checks (Listings 9.5 to 9.7) ---
class DisclosureError(ValueError):
    pass

class Draft(Contract):
    text: str = Field(max_length=3000)
    evidence_ids: list[str] = []

VIEWS = {
    "analyst": {"incident", "decision", "evidence", "blast_radius", "plan", "actions", "approval"},
    "user":    {"incident_id", "own_account_actions", "next_steps"},   # ❶
}
PLAIN = {"revoke_sessions": "we signed you out of every session",
         "require_password_reset": "you'll be asked to set a new password at your next sign-in"}

def incident_record(incident_id: str, state: dict | None = None) -> dict:
    record, _ = load_incident(db, incident_id, ax.reader)
    stages = {k: v.decision.model_dump() for k, v in record.stages.items() if v.decision}
    if state and state.get("incident_id") == incident_id and state.get("investigation") is not None:
        g = state                                           # this run's own graph state
    else:                                                   # a status request: the incident's original run
        g = graph.get_state({"configurable": {"thread_id": incident_id}}).values or {}
    acts = [dict(r) for r in db.execute("SELECT action, target, status, result FROM remediation_actions "
                                        "WHERE incident_id = ?", (incident_id,))]
    return {"incident": {"incident_id": incident_id, **record.alert.model_dump()}, "decision": stages,
            "evidence": [o.observation_id for o in record.observations], "blast_radius": g.get("blast_radius"),
            "plan": g.get("plan"), "actions": acts, "approval": g.get("approval")}

def public_fields(record: dict, user_id: str) -> dict:
    """Per-user fields: only the actions taken on this user's own account."""
    own = [a for a in record["actions"] if a["target"] == f"user:{user_id}" and a["status"] == "DONE"]
    return {**record, "incident_id": record["incident"]["incident_id"],
            "own_account_actions": [PLAIN[a["action"]] for a in own if a["action"] in PLAIN],
            "next_steps": ["Set a new password when asked.", "Report any sign-in prompt you didn't start."]}

def audience_view(record: dict, audience: str, user_id: str) -> dict:
    view = {k: v for k, v in public_fields(record, user_id).items() if k in VIEWS[audience]}   # ❷
    view["audience"] = audience
    return view

IDENTIFIERS = re.compile(r"userid\d+|(?:\d{1,3}\.){3}\d{1,3}|unknown-\d+|laptop-\d+|obs-[0-9a-f]+")

def identifiers_in(view: dict) -> set[str]:
    return set(IDENTIFIERS.findall(json.dumps(view)))

def check_disclosure(draft: str, view: dict) -> None:
    leaked = set(IDENTIFIERS.findall(draft)) - identifiers_in(view)
    if leaked:
        raise DisclosureError(f"Draft mentions {sorted(leaked)}")

def check_report_citations(draft: Draft, record: dict) -> None:
    unknown = [e for e in draft.evidence_ids if e not in set(record["evidence"])]
    if unknown:
        raise ValueError(f"Unknown citations: {unknown}")

def template_draft(view: dict) -> Draft:
    if view["audience"] == "user":
        steps = "; ".join(view["own_account_actions"]) or "no changes were needed on your account"
        return Draft(text=f"Security notice for incident {view['incident_id']}: we saw sign-in attempts on your "
                          f"account that weren't yours. To protect you, {steps}. Next: " + " ".join(view["next_steps"]))
    dec = view["decision"]
    done = ", ".join(f"{a['action']} {a['target']} ({a['status']})" for a in view["actions"]) or "none"
    cite = view["evidence"][:4]
    return Draft(text=(f"{view['incident']['incident_id']}: Triage {dec['triage']['status']}, Investigation "
                       f"{dec.get('investigation', {}).get('status', '-')}. {dec.get('investigation', dec['triage'])['reason']} "
                       f"Actions: {done}. Approved by {(view['approval'] or {}).get('by', '-')}. "
                       f"Evidence: {', '.join(cite)}."), evidence_ids=cite)

def write_report(view: dict) -> Draft:
    if hasattr(ax.model, "chat"):
        return Draft.model_validate(ax.model.chat(
            f"Write a short incident message for the {view['audience']}. Use only the fields given. "
            "List the observation IDs you relied on in evidence_ids.", json.dumps(view), Draft))
    return template_draft(view)

def recipients_for(record: dict) -> list[tuple[str, str]]:
    affected = sorted({a["target"].split(":", 1)[1] for a in record["actions"]
                       if a["target"].startswith("user:") and a["status"] == "DONE"})
    return [("analyst", "")] + [("user", u) for u in affected]

def reporting_for(incident_id: str, state: dict | None = None, users: bool = True) -> list[dict]:
    record = incident_record(incident_id, state)
    outbound = []
    for audience, user_id in recipients_for(record)[: None if users else 1]:   # ❶
        view = audience_view(record, audience, user_id)
        draft = write_report(view)
        try:
            check_disclosure(draft.text, view)
            check_report_citations(draft, record)                          # ❷
            outbound.append({"to": user_id or "analyst-queue", "audience": audience, "text": draft.text,
                             "needs_review": audience != "analyst"})
        except (DisclosureError, ValueError) as err:
            outbound.append({"to": "analyst-queue", "audience": audience, "held": str(err)})
    return outbound

for message in reporting_for("ALT-1003"):
    print(json.dumps(message, indent=1)[:700], "\n")''')

code(r'''# --- Step 9.5b: plant another user's ID and the attacker's IP in a user notice ---
record_1003 = incident_record("ALT-1003")
user_view = audience_view(record_1003, "user", "userid123")
planted = "Your account was accessed from 198.51.100.4, and userid118 was targeted too."
try:
    check_disclosure(planted, user_view)
except DisclosureError as err:
    print("held for an analyst:", err)
print("user view fields:", sorted(user_view))''')

md("""## Step 9.6: Four agents, one graph

The router sits at START (Listing 9.8). The router's decision is a contract field, and the graph maps each route to a node; an unknown route fails rather than guessing. Every incident path ends at Reporting, so every incident is accounted for. Help-desk reports start Chapter 7's intake in its own thread, and a status request reads the same incident record the original run wrote.

Four messages from the mailbox: a detection alert, a help-desk form, an analyst asking about ALT-1003, and a newsletter.""")
code(r'''# --- Step 9.6: router + four agents (Listing 9.8) ---
from aegis.intake import build_intake_graph, new_intake
from aegis.contracts import HelpDeskReport
from aegis.intake import when

intake_graph = build_intake_graph(SqliteSaver(sqlite3.connect(LAB_DB, check_same_thread=False)), model=ax.model if hasattr(ax.model, "chat") else None)

class FullState(AegisState, total=False):
    message: dict
    route: dict
    outbound: list

def router_node(state):
    msg = Message.model_validate(state["message"])
    decision = route(msg)
    update = {"route": decision.model_dump(), "handoffs": 0}
    found = re.search(r"for (userid\d+) from ((?:\d{1,3}\.){3}\d{1,3})", msg.text)
    if decision.route == "triage" and found is None:      # no account and address to triage: a person decides
        decision = decision.model_copy(update={"route": "analyst"})
        update["route"] = decision.model_dump()
    if decision.route == "triage":
        alert = Alert(alert_id=f"ALT-{msg.message_id}", user_id=found.group(1), source_ip=found.group(2),
                      failed_attempts=1, successful_attempts=0, device_known=False)
        update.update(incident_id=alert.alert_id, alert=alert.model_dump())
    elif decision.route == "reporting":
        update["incident_id"] = INCIDENT_ID.search(msg.text).group(0)
    return update

def intake_node(state):
    msg = Message.model_validate(state["message"])
    report = HelpDeskReport(report_id=msg.message_id, user_id=msg.user_id, received_at=when("2026-09-15T09:05:00Z"),
                            text=msg.text)
    out = intake_graph.invoke(new_intake(report), {"configurable": {"thread_id": f"intake-{msg.message_id}"}})
    question = out["__interrupt__"][0].value["question"] if "__interrupt__" in out else None
    return {"outbound": [{"to": f"user:{msg.user_id}", "audience": "user", "text": question, "needs_review": False}]}

def to_analyst(state):
    return {"outbound": [{"to": "analyst-queue", "audience": "analyst",
                          "text": f"Needs a person: {state['route']['reason']} {state['route'].get('scores', {})}"}]}

def reporting(state):
    status_request = state["route"]["route"] == "reporting"             # an analyst asked: answer only them
    return {"outbound": (state.get("outbound") or []) + reporting_for(state["incident_id"], state,
                                                                      users=not status_request)}

def next_or_report(node_next):
    """Wrap Chapter 6 and 8 routing: when an incident is finished, go to Reporting instead of END."""
    def wrapped(state):
        nxt = node_next(state)
        return "reporting" if nxt == END else nxt
    return wrapped

full = StateGraph(FullState)
for name, fn in [("router", router_node), ("triage", triage_node), ("investigation", investigation_node),
                 ("remediation", remediation_node), ("validate_plan", validate_node), ("approve", approve),
                 ("execute", execute_node), ("escalate_to_analyst", escalate_to_analyst), ("intake", intake_node),
                 ("to_analyst", to_analyst)]:
    full.add_node(name, fn)
full.add_node("reporting", reporting, retry_policy=RetryPolicy(max_attempts=3, retry_on=TRANSIENT))
full.add_edge(START, "router")
full.add_conditional_edges("router", lambda s: s["route"]["route"],                         # ❶
                           {"triage": "triage", "intake": "intake", "reporting": "reporting",
                            "analyst": "to_analyst", "none": END})
full.add_conditional_edges("triage", next_or_report(after_triage), ["investigation", "reporting"])     # ❷
full.add_conditional_edges("investigation", next_or_report(after_investigation),
                           ["remediation", "escalate_to_analyst", "reporting"])
full.add_edge("remediation", "validate_plan")
full.add_conditional_edges("validate_plan", lambda s: "escalate_to_analyst" if s.get("analyst_reason") else "approve",
                           ["approve", "escalate_to_analyst"])
full.add_conditional_edges("approve", lambda s: "execute" if s["approval"]["value"] == "approve"
                           else "escalate_to_analyst", ["execute", "escalate_to_analyst"])
for node in ("execute", "escalate_to_analyst"):
    full.add_edge(node, "reporting")
full.add_edge("intake", END)
full.add_edge("to_analyst", END)
full.add_edge("reporting", END)
aegis_graph = full.compile(checkpointer=SqliteSaver(sqlite3.connect(LAB_DB, check_same_thread=False)))   # one connection per saver

def handle(message_id: str, approver: str | None = "analyst:a17") -> dict:
    msg = next(m for m in messages if m.message_id == message_id)
    cfg = {"configurable": {"thread_id": f"msg-{message_id}"}}
    out = aegis_graph.invoke({"message": msg.model_dump()}, cfg)
    while "__interrupt__" in out and approver:                             # a plan waiting for approval
        out = aegis_graph.invoke(Command(resume={"from": approver, "value": "approve"}), cfg)
    final = aegis_graph.get_state(cfg).values
    path = [f"{k} {(final.get(k) or {}).get('status')}" for k in ("triage", "investigation", "execution") if final.get(k)]
    print(f"{message_id} [{final['route']['route']} by {final['route']['reason']}] {' -> '.join(path) or ''} -> "
          f"outbound {[o['audience'] + ('(held)' if 'held' in o else '') for o in final.get('outbound') or []] or 'none'}")
    return final

pick = {r["label"]: r["message_id"] for r in reversed(mailbox)}
siem_alert = next(m.message_id for m in messages if m.source == "siem" and "userid126" in m.text)
finals = {mid: handle(mid) for mid in (siem_alert, pick["intake"], "MSG-015", pick["none"])}''')

md("""## Step 9.7: Discovery: tools and agents found at run time

Discovery is for noticing change, not adopting it.

- `check_tools()` is Listing 9.9. It asks the MCP server what it offers and compares that with the pinned list. Here the identity team ships a new server version that adds `disable_account` and rewords `block_ip`'s description with an instruction aimed at the model. New tools are reported for review; changed ones are treated as a possible rug pull, and the executor keeps failing closed.
- `find_agent()` is Listing 9.10. Aegis looks an agent up in its own registry of approved agents, fetches the Agent Card from the well-known address, and verifies its Ed25519 signature against the key recorded at approval. A card that's been altered, or an agent that isn't registered, is refused.""")
code(r'''# --- Step 9.7: tool and agent discovery (Listings 9.9 and 9.10) ---
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

class ToolDiff(Contract):
    new: list[str]
    removed: list[str]
    changed: list[str]

APPROVED_TOOLS = {"remediation": PINNED_TOOLS}
OWNER_PAGES = []

async def check_tools(client, server: str) -> ToolDiff:
    offered = {t.name: tool_hash(t) for t in await client.get_tools(server_name=server)}
    approved_ = APPROVED_TOOLS[server]
    diff = ToolDiff(new=sorted(offered.keys() - approved_.keys()),                  # ❶
                    removed=sorted(approved_.keys() - offered.keys()),
                    changed=sorted(n for n in offered.keys() & approved_.keys() if offered[n] != approved_[n]))   # ❷
    if diff.removed or diff.changed:
        OWNER_PAGES.append((server, diff))                                          # ❸
    return diff

print("today:      ", run_async(check_tools(client, "remediation")))
changed_client = mcp_client("changed")
print("new version:", run_async(check_tools(changed_client, "remediation")))
client = changed_client
try:
    run_async(load_write_tools())
except RuntimeError as err:
    print("executor:", err)
client = mcp_client()

class NoApprovedAgent(LookupError): pass
class AgentMismatch(ValueError): pass

REGISTRY = json.loads(fetch_text("agent_registry.json"))

def fetch_card(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=10) as resp:
        return json.load(resp)

def verify_signature(card: dict, public_key_b64: str) -> None:
    body = {k: v for k, v in card.items() if k != "signatures"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
    try:
        key.verify(base64.b64decode(card["signatures"][0]["signature"]), canonical)
    except (InvalidSignature, KeyError, IndexError) as err:
        raise AgentMismatch("Agent Card signature does not verify") from err

def find_agent(skill: str, base_url: str | None = None) -> dict:
    entry = REGISTRY.get(skill)                                                     # ❶
    if entry is None:
        raise NoApprovedAgent(skill)
    card = fetch_card(f"{evidence_url()}/{base_url or entry['base_url']}/.well-known/agent-card.json")
    verify_signature(card, entry["public_key"])                                     # ❷
    if skill not in {s["id"] for s in card["skills"]}:
        raise AgentMismatch(f"{entry['name']} doesn't offer {skill}")
    return card                                                                     # ❸

print("verified:", find_agent("isolate_device")["name"])
for attempt in (lambda: find_agent("isolate_device", "agents/endpoint-isolation-tampered"),
                lambda: find_agent("disable_account")):
    try:
        attempt()
    except (AgentMismatch, NoApprovedAgent) as err:
        print("refused:", type(err).__name__, err)''')

md("""## Step 9.8: Evaluation — test routing, reliability, and reporting""")
code(r'''# --- Step 9.8: Chapter 9 checks ---
auto = [(i, d) for i, d in routed.items() if d.reason == "model"]
checks9 = {
    "routing: policy beats rules for an admin account": routed[next(m.message_id for m in messages
                                                                    if m.user_id in PROTECTED_USERS)].route == "analyst",
    "routing: every rule route is correct": all(d.route == labels[i] for i, d in routed.items() if d.reason == "rule"),
    "routing: every model route records its scores": all(d.scores for _, d in auto),
    "routing: unsure messages go to a person": all(d.route == "analyst" for d in routed.values()
                                                  if d.reason in ("low_confidence", "ambiguous")),
    "reliability: transient errors were retried": flaky.calls == 3,
    "reliability: invalid output was not retried": Invalid.calls == 1,
    "reporting: the user notice names no one else": all(
        "held" not in o and not (set(IDENTIFIERS.findall(o["text"])) - {"userid123"})
        for o in reporting_for("ALT-1003") if o["audience"] == "user"),
    "reporting: a planted leak is held": raises(lambda: check_disclosure(planted, user_view), DisclosureError),
    "graph: every incident path ends at Reporting": bool(finals[siem_alert].get("outbound"))
        and finals["MSG-015"]["route"]["route"] == "reporting",
    "discovery: a changed tool is caught": bool(OWNER_PAGES) and "block_ip" in OWNER_PAGES[-1][1].changed,
    "discovery: a tampered Agent Card is refused": raises(
        lambda: find_agent("isolate_device", "agents/endpoint-isolation-tampered"), AgentMismatch),
}
for name, passed in checks9.items():
    print("PASS" if passed else "FAIL", name)
if not hasattr(ax.model, "chat"):
    assert all(checks9.values()), "a Chapter 9 check failed"''')

md("""## Where this leaves Aegis

Aegis is a team of four agents behind one router. Work arrives in any form and reaches the right agent by policy, rules, or a model that knows when it isn't sure. Investigation sees what's connected; Remediation proposes, code validates, a person approves, and another team's server executes and checks again; Reporting tells each audience only what it may see. Everything the network suggests, tools or agents, is checked against what people approved.

What Aegis can't do yet is prove any of this works well enough to trust. Part III measures it: Chapter 10 builds the golden set, the evaluations, and the traces, and Chapter 11 attacks it.""")

nbf.validate(nb)
nbf.write(nb, out)
print(f"wrote {len(cells)} cells | remediation sha {SUBS['{{REMEDIATION_SHA}}'][:12]} | skill 1.2 sha "
      f"{SUBS['{{SKILL_12}}'][:12]} | pinned tools {sorted(TOOL_HASHES)}")
