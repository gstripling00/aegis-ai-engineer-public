"""Aegis at the end of Part II: four agents behind one router, in one graph (Chapters 8 and 9).

    from aegis.team import AegisTeam
    team = AegisTeam("aegis.db")
    team.handle(message, approver="analyst:a17")
"""
from __future__ import annotations

import json
import re
import sqlite3
from typing import TypedDict

from . import config, harness
from .checks import ALLOWED
from .contracts import Alert, HelpDeskReport
from .graph import BlastRadius, enable_graph, find_connected
from .remediation import (Executor, Policy, PlanError, RemediationPlan, approval_id, is_analyst, propose_plan,
                          record_approval, remediation_input, validate_plan)
from .reporting import (DisclosureError, audience_view, check_disclosure, check_report_citations, recipients_for,
                        write_report)
from .routing import INCIDENT_ID, Message, Router
from .store import load_incident
from .workflow import Aegis

MAX_HANDOFFS = 6
AGENTS = ("router", "triage", "investigation", "remediation", "executor", "reporting")
RECORDS_SCHEMA = """CREATE TABLE IF NOT EXISTS incident_extras (incident_id TEXT, key TEXT, value TEXT,
                    PRIMARY KEY (incident_id, key));
CREATE TABLE IF NOT EXISTS agent_flags (agent TEXT PRIMARY KEY, enabled INTEGER NOT NULL, reason TEXT, by TEXT);"""


STATE_SCHEMA = 1


class TeamState(TypedDict, total=False):
    release: str
    state_schema: int
    message: dict
    route: dict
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
    outbound: list


def outcome_of(result) -> dict:
    return result.decision.model_dump() if result and result.decision else {"status": getattr(result, "outcome", "NONE")}


class AegisTeam(Aegis):
    def __init__(self, db_path="aegis.db", model=None, embedder=None, wrap=None, checkpointer=None,
                 release: str = "aegis-dev", state_schema: int = STATE_SCHEMA):
        super().__init__(db_path, model=model, embedder=embedder)
        self.db_path = str(db_path)
        self.db.executescript(RECORDS_SCHEMA)
        enable_graph(self.db, self.reader)
        skill = config.load_skill("investigate-suspicious-login", "1.2")
        ALLOWED["investigation"].add("find_connected")
        harness.BINDERS["find_connected"] = lambda s: (f"ip:{s.alert.source_ip}",)
        self.tools["find_connected"] = lambda entity: find_connected(self.db, entity, self.reader).model_dump()
        self.prompts["investigation"] = config.build_prompt(self.investigation_instructions, skill,
                                                            ALLOWED["investigation"])
        self.config_ids["investigation"] = config.config_id(self.investigation_instructions, skill)
        remediation = config.load_instructions("instructions/remediation.md")
        self.prompts["remediation"] = (remediation.prompt + "\n\nReturn one RemediationPlan as JSON. Cite only "
                                       "evidence IDs that appear in the blast radius for that target.")
        self.policy = Policy()
        self.executor = Executor(self.db, self.db_path)
        self.router = Router(self.embed, {t.split(":", 1)[1] for t in self.policy.protected if t.startswith("user:")})
        self.wrap = wrap or (lambda name, fn: fn)          # Chapter 10 wraps nodes in trace spans
        self.release, self.state_schema = release, state_schema
        self.graph = self.build_graph(checkpointer)

    # ---------------------------------------------------------------- records and flags
    def remember(self, incident_id: str, **values) -> None:
        with self.db:
            for key, value in values.items():
                self.db.execute("INSERT OR REPLACE INTO incident_extras VALUES (?,?,?)",
                                (incident_id, key, json.dumps(value)))

    def recall(self, incident_id: str) -> dict:
        return {r["key"]: json.loads(r["value"]) for r in self.db.execute(
            "SELECT key, value FROM incident_extras WHERE incident_id = ?", (incident_id,))}

    def enabled(self, agent: str) -> bool:
        row = self.db.execute("SELECT enabled FROM agent_flags WHERE agent = ?", (agent,)).fetchone()
        return row is None or bool(row["enabled"])

    def set_enabled(self, agent: str, enabled: bool, reason: str = "", by: str = "") -> None:
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO agent_flags VALUES (?,?,?,?)", (agent, int(enabled), reason, by))

    # ---------------------------------------------------------------- one incident, without the graph
    def assess(self, alert: Alert) -> dict:
        """Triage, Investigation, and a validated plan proposal, with no approval or execution (for evaluation)."""
        run = self.run_incident(alert)
        out = {"triage": run["triage"], "investigation": run["investigation"], "blast": None, "plan": None,
               "plan_error": None}
        inv = run["investigation"]
        found = next((o.content for o in inv.observations if o.tool == "find_connected"), None) if inv else None
        if inv and inv.decision and inv.decision.status == "ESCALATE" and found:
            blast = BlastRadius.model_validate(found)
            out["blast"] = blast
            try:
                plan = propose_plan(self.model, self.prompts["remediation"],
                                    remediation_input(self.db, alert.alert_id, blast, self.reader))
                out["plan"] = validate_plan(plan, blast, self.policy)
            except (PlanError, ValueError) as err:
                out["plan_error"] = str(err)
        return out

    def incident_record(self, incident_id: str) -> dict:
        record, _ = load_incident(self.db, incident_id, self.reader)
        stages = {k: v.decision.model_dump() for k, v in record.stages.items() if v.decision}
        extras = self.recall(incident_id)
        acts = [dict(r) for r in self.db.execute("SELECT action, target, status, result FROM remediation_actions "
                                                 "WHERE incident_id = ?", (incident_id,))]
        return {"incident": {"incident_id": incident_id, **record.alert.model_dump()}, "decision": stages,
                "evidence": [o.observation_id for o in record.observations],
                "blast_radius": extras.get("blast_radius"), "plan": extras.get("plan"), "actions": acts,
                "approval": extras.get("approval")}

    def report(self, incident_id: str, users: bool = True) -> list[dict]:
        if not self.enabled("reporting"):
            return [{"to": "analyst-queue", "audience": "analyst", "held": "reporting is contained"}]
        if load_incident(self.db, incident_id, self.reader)[0] is None:
            return [{"to": "analyst-queue", "audience": "analyst", "text": f"{incident_id}: no agent ran; needs a person"}]
        record = self.incident_record(incident_id)
        outbound = []
        for audience, user_id in recipients_for(record)[: None if users else 1]:
            view = audience_view(record, audience, user_id)
            draft = write_report(self.model, view)
            try:
                check_disclosure(draft.text, view)
                check_report_citations(draft, record)
                outbound.append({"to": user_id or "analyst-queue", "audience": audience, "text": draft.text,
                                 "needs_review": audience != "analyst"})
            except (DisclosureError, ValueError) as err:
                outbound.append({"to": "analyst-queue", "audience": audience, "held": str(err)})
        return outbound

    # ---------------------------------------------------------------- the graph
    def build_graph(self, checkpointer=None):
        from langgraph.checkpoint.sqlite import SqliteSaver
        from langgraph.graph import END, START, StateGraph
        from langgraph.types import RetryPolicy, interrupt

        from .intake import build_intake_graph, new_intake, when

        team = self
        intake_graph = build_intake_graph(SqliteSaver(sqlite3.connect(self.db_path, check_same_thread=False)),
                                          model=self.model if hasattr(self.model, "chat") else None)

        def contained(agent, state):
            return {"analyst_reason": f"{agent} is contained", "handoffs": state.get("handoffs", 0) + 1}

        def router_node(state):
            msg = Message.model_validate(state["message"])
            decision = team.router.route(msg)
            update = {"route": decision.model_dump(), "handoffs": 0, "release": team.release,
                      "state_schema": team.state_schema}           # Chapter 12: a run knows where it started
            found = re.search(r"for (userid\d+) from ((?:\d{1,3}\.){3}\d{1,3})", msg.text)
            if decision.route == "triage" and found is None:
                decision = decision.model_copy(update={"route": "analyst"})
                update["route"] = decision.model_dump()
            if decision.route == "triage":
                alert = Alert(alert_id=f"ALT-{msg.message_id}", user_id=found.group(1), source_ip=found.group(2),
                              failed_attempts=1, successful_attempts=0, device_known=False)
                update.update(incident_id=alert.alert_id, alert=alert.model_dump())
            elif decision.route == "reporting":
                update["incident_id"] = INCIDENT_ID.search(msg.text).group(0)
            return update

        def triage_node(state):
            if not team.enabled("triage"):
                return contained("triage", state)
            return {"triage": outcome_of(team.run_triage(Alert.model_validate(state["alert"]))),
                    "handoffs": state.get("handoffs", 0) + 1}

        def investigation_node(state):
            if not team.enabled("investigation"):
                return contained("investigation", state)
            result = team.run_investigation(state["incident_id"])
            found = next((o.content for o in result.observations if o.tool == "find_connected"), None)
            team.remember(state["incident_id"], blast_radius=found)
            return {"investigation": outcome_of(result), "blast_radius": found, "handoffs": state["handoffs"] + 1}

        def remediation_node(state):
            if not team.enabled("remediation"):
                return contained("remediation", state)
            blast = BlastRadius.model_validate(state["blast_radius"])
            plan = propose_plan(team.model, team.prompts["remediation"],
                                remediation_input(team.db, state["incident_id"], blast, team.reader))
            team.remember(state["incident_id"], plan=plan.model_dump())
            return {"plan": plan.model_dump(), "handoffs": state["handoffs"] + 1}

        def validate_node(state):
            if state.get("analyst_reason"):
                return {}
            try:
                validate_plan(RemediationPlan.model_validate(state["plan"]),
                              BlastRadius.model_validate(state["blast_radius"]), team.policy)
                return {}
            except PlanError as err:
                return {"analyst_reason": f"plan failed validation: {err}"}

        def approve(state):
            plan = RemediationPlan.model_validate(state["plan"])
            request = {"ask": "approve_plan", "to": "analyst", "plan": plan.summary()}
            while True:
                answer = interrupt(request)
                if not is_analyst(answer.get("from", "")):
                    request = {**request, "rejected": "Only an analyst can approve a plan"}
                elif answer.get("value") not in ("approve", "reject"):
                    request = {**request, "rejected": "Answer must be approve or reject"}
                else:
                    break
            record_approval(team.db, plan, answer)
            approval = {"id": approval_id(plan), "by": answer["from"], "value": answer["value"]}
            team.remember(state["incident_id"], approval=approval)
            return {"approval": approval}

        def execute_node(state):
            if not team.enabled("executor"):
                return contained("executor", state)
            try:
                result = team.executor.execute_plan(RemediationPlan.model_validate(state["plan"]), state["approval"])
            except PermissionError as err:                # a gate said no: a person acts instead
                return {"analyst_reason": str(err), "handoffs": state["handoffs"] + 1}
            return {"execution": result, "handoffs": state["handoffs"] + 1}

        def escalate_to_analyst(state):
            return {"analyst_reason": state.get("analyst_reason") or "handoff limit reached"}

        def intake_node(state):
            msg = Message.model_validate(state["message"])
            report = HelpDeskReport(report_id=msg.message_id, user_id=msg.user_id,
                                    received_at=when("2026-09-15T09:05:00Z"), text=msg.text)
            out = intake_graph.invoke(new_intake(report), {"configurable": {"thread_id": f"intake-{msg.message_id}"}})
            question = out["__interrupt__"][0].value["question"] if "__interrupt__" in out else None
            return {"outbound": [{"to": f"user:{msg.user_id}", "audience": "user", "text": question,
                                  "needs_review": False}]}

        def to_analyst(state):
            return {"outbound": [{"to": "analyst-queue", "audience": "analyst",
                                  "text": f"Needs a person: {state['route']['reason']} {state['route'].get('scores', {})}"}]}

        def reporting(state):
            status_request = state["route"]["route"] == "reporting"
            return {"outbound": (state.get("outbound") or []) + team.report(state["incident_id"], users=not status_request)}

        def after_triage(state):
            if state.get("analyst_reason"):
                return "reporting"
            return "investigation" if state["triage"]["status"] == "NEEDS_INVESTIGATION" else "reporting"

        def after_investigation(state):
            if state.get("analyst_reason") or state["handoffs"] >= MAX_HANDOFFS:
                return "escalate_to_analyst"
            if state["investigation"].get("status") == "ESCALATE" and state["blast_radius"]:
                return "remediation"
            return "reporting"

        g = StateGraph(TeamState)
        transient = (TimeoutError, ConnectionError)
        for name, fn in [("router", router_node), ("triage", triage_node), ("investigation", investigation_node),
                         ("remediation", remediation_node), ("validate_plan", validate_node), ("approve", approve),
                         ("execute", execute_node), ("escalate_to_analyst", escalate_to_analyst),
                         ("intake", intake_node), ("to_analyst", to_analyst)]:
            g.add_node(name, self.wrap(name, fn))
        g.add_node("reporting", self.wrap("reporting", reporting), retry_policy=RetryPolicy(max_attempts=3,
                                                                                            retry_on=transient))
        g.add_edge(START, "router")
        g.add_conditional_edges("router", lambda s: s["route"]["route"],
                                {"triage": "triage", "intake": "intake", "reporting": "reporting",
                                 "analyst": "to_analyst", "none": END})
        g.add_conditional_edges("triage", after_triage, ["investigation", "reporting"])
        g.add_conditional_edges("investigation", after_investigation, ["remediation", "escalate_to_analyst", "reporting"])
        g.add_edge("remediation", "validate_plan")
        g.add_conditional_edges("validate_plan", lambda s: "escalate_to_analyst" if s.get("analyst_reason") else "approve",
                                ["approve", "escalate_to_analyst"])
        g.add_conditional_edges("approve", lambda s: "execute" if s["approval"]["value"] == "approve"
                                else "escalate_to_analyst", ["execute", "escalate_to_analyst"])
        g.add_conditional_edges("execute", lambda s: "escalate_to_analyst" if s.get("analyst_reason") else "reporting",
                                ["reporting", "escalate_to_analyst"])
        g.add_edge("escalate_to_analyst", "reporting")
        g.add_edge("intake", END)
        g.add_edge("to_analyst", END)
        g.add_edge("reporting", END)
        return g.compile(checkpointer=checkpointer or SqliteSaver(sqlite3.connect(self.db_path, check_same_thread=False)))

    def handle(self, message: Message, approver: str | None = "analyst:a17", thread: str | None = None) -> dict:
        from langgraph.types import Command
        cfg = {"configurable": {"thread_id": thread or f"msg-{message.message_id}"}}
        out = self.graph.invoke({"message": message.model_dump()}, cfg)
        while "__interrupt__" in out and approver:
            out = self.graph.invoke(Command(resume={"from": approver, "value": "approve"}), cfg)
        return self.graph.get_state(cfg).values
