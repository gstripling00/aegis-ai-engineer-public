"""The Remediation agent and the executor: propose, validate, approve, execute (Chapter 8).

The model only proposes. Code validates the plan against policy, a person approves it, and
the executor (plain code) calls another team's write tools over MCP with the approval ID
and an idempotency key. The executor never reports PARTIAL as success.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import hashlib
import json
import os
import sys
from importlib import resources
from typing import Literal

from pydantic import Field

from .contracts import Access, Contract
from .graph import BlastRadius
from .sources import fetch_csv
from .store import decision_of

WRITE_TOOLS = {"revoke_sessions", "block_ip", "require_password_reset"}
PINNED_TOOLS: dict = json.loads(resources.files("aegis").joinpath("pinned_tools.json").read_text())
SERVER = resources.files("aegis.servers").joinpath("remediation_server.py")
CORPORATE_RANGES = {"ip:192.0.2.10"}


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


class PlanError(ValueError):
    pass


class Policy:
    """Protected targets come from the directory and the network team; the rules from Table 8.3."""
    def __init__(self):
        directory = fetch_csv("users.csv", {"user_id", "account_type"})
        self.protected = {f"user:{u['user_id']}" for u in directory if u["account_type"] != "user"} | CORPORATE_RANGES

    def allows(self, name: str, target: str) -> bool:
        return target.startswith("ip:") if name == "block_ip" else target.startswith("user:")


def evidence_of(blast: BlastRadius, target: str) -> set[str]:
    if target == blast.start:
        return {e for c in blast.connected if c.hops == 1 for e in c.evidence_ids}
    return {e for c in blast.connected if c.entity == target for e in c.evidence_ids}


def validate_plan(plan: RemediationPlan, blast_radius: BlastRadius, policy: Policy) -> RemediationPlan:
    known = {c.entity for c in blast_radius.connected} | {blast_radius.start}
    for a in plan.actions:
        if a.target not in known:
            raise PlanError(f"{a.target} is not in the blast radius")
        if a.target in policy.protected:
            raise PlanError(f"{a.target} is protected")
        if not a.evidence_ids or not set(a.evidence_ids) <= evidence_of(blast_radius, a.target):
            raise PlanError(f"Unsupported evidence for {a.target}")
        if not policy.allows(a.name, a.target):
            raise PlanError(f"{a.name} not allowed on {a.target}")
    return plan


def sign_ins_from(db, start: str, users: list[str]) -> dict:
    ip = start.split(":", 1)[1]
    out = {}
    for u in users:
        rows = db.execute("SELECT result, COUNT(*) n FROM auth_logs WHERE user_id = ? AND source_ip = ? GROUP BY result",
                          (u.split(":", 1)[1], ip)).fetchall()
        out[u] = {r["result"]: r["n"] for r in rows}
    return out


def remediation_input(db, incident_id: str, blast: BlastRadius, access: Access) -> dict:
    """Structured state only: Investigation's decision and the blast radius, never its reasoning or raw logs."""
    users = [c.entity for c in blast.connected if c.entity.startswith("user:")]
    return {"incident_id": incident_id,
            "investigation": decision_of(db, incident_id, "investigation", access).model_dump(),
            "blast_radius": blast.model_dump(), "sign_ins_from_start": sign_ins_from(db, blast.start, users)}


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
        actions.append({"name": "block_ip", "target": blast.start, "reason": "Source of the attack.", "evidence_ids": hop1})
        return {"incident_id": payload["incident_id"], "actions": actions[:5], "watch_only": watch}


def propose_plan(model, prompt: str, payload: dict) -> RemediationPlan:
    if hasattr(model, "chat"):
        return RemediationPlan.model_validate(model.chat(prompt, json.dumps(payload), RemediationPlan))
    return RemediationPlan.model_validate(ScriptedRemediation()(prompt, payload))


APPROVALS_SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (approval_id TEXT PRIMARY KEY, plan TEXT NOT NULL, value TEXT NOT NULL,
                                      by TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS remediation_actions (incident_id TEXT, idempotency_key TEXT PRIMARY KEY,
    approval_id TEXT, action TEXT, target TEXT, status TEXT, result TEXT);
"""


def approval_id(plan: RemediationPlan) -> str:
    return "APR-" + hashlib.sha256(plan.model_dump_json().encode()).hexdigest()[:12]


def is_analyst(sender: str) -> bool:
    return sender.startswith("analyst:")


def record_approval(db, plan: RemediationPlan, answer: dict) -> None:
    with db:
        db.execute("INSERT OR REPLACE INTO approvals VALUES (?,?,?,?)",
                   (approval_id(plan), plan.model_dump_json(), answer["value"], answer["from"]))


def tool_hash(t) -> str:
    schema = t.args_schema if isinstance(t.args_schema, dict) else t.args_schema.model_json_schema()
    return hashlib.sha256(json.dumps({"name": t.name, "description": t.description, "schema": schema},
                                     sort_keys=True).encode()).hexdigest()


def run_async(coro):
    """Run a coroutine from synchronous graph code, even inside Jupyter's event loop."""
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        return pool.submit(asyncio.run, coro).result()


def tool_result(raw) -> dict:
    text = raw if isinstance(raw, str) else "".join(b.get("text", "") for b in raw)
    if text.startswith("Error executing tool"):
        raise RuntimeError(text)
    return json.loads(text)


class Executor:
    """Holds the write tools. No model ever does. Gates run before any plan executes (Chapter 11 adds OPA)."""
    def __init__(self, db, lab_db_path: str, server=None, variant: str = ""):
        from langchain_mcp_adapters.client import MultiServerMCPClient
        self.db, self.gates, self.crash_after = db, [], None
        db.executescript(APPROVALS_SCHEMA)
        env = {**os.environ, "AEGIS_LAB_DB": str(lab_db_path), "AEGIS_SERVER_VARIANT": variant,
               "AEGIS_IDP_DB": os.environ.get("AEGIS_IDP_DB", "idp_sim.db")}
        self.client = MultiServerMCPClient({"remediation": {"command": sys.executable, "args": [str(server or SERVER)],
                                                            "transport": "stdio", "env": env}})
        self._tools = None

    def load_write_tools(self) -> dict:
        tools = [t for t in run_async(self.client.get_tools()) if t.name in WRITE_TOOLS]
        if {t.name: tool_hash(t) for t in tools} != {n: PINNED_TOOLS[n] for n in WRITE_TOOLS}:
            raise RuntimeError("Remediation tools changed; review required")
        return {t.name: t for t in tools}

    @property
    def tools(self) -> dict:
        if self._tools is None:
            self._tools = self.load_write_tools()
        return self._tools

    def execute_plan(self, plan: RemediationPlan, approval: dict, tools: dict | None = None) -> dict:
        for gate in self.gates:                       # e.g. OPA policy, the agent's kill switch
            gate(plan, approval)
        tools = tools or self.tools
        results = []
        for n, a in enumerate(plan.actions):
            if self.crash_after is not None and n == self.crash_after:
                raise RuntimeError("executor crashed")
            key = f"{plan.incident_id}:{a.name}:{a.target}"
            value = a.target.split(":", 1)[1]
            args = {"approval_id": approval["id"], "idempotency_key": key,
                    **({"ip": value} if a.name == "block_ip" else {"user_id": value})}
            result = {"action": a.name, "target": a.target, "status": "FAILED"}
            for _ in (1, 2):                          # retry once, with the same key
                try:
                    result = tool_result(run_async(tools[a.name].ainvoke(args)))
                    break
                except Exception as exc:
                    result = {**result, "error": str(exc)[:160]}
            with self.db:
                self.db.execute("INSERT OR REPLACE INTO remediation_actions VALUES (?,?,?,?,?,?,?)",
                                (plan.incident_id, key, approval["id"], a.name, a.target, result["status"],
                                 json.dumps(result)))
            results.append(result)
        return {"status": "DONE" if all(r["status"] == "DONE" for r in results) else "PARTIAL", "results": results}
