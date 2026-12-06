"""The bounded agent loop, the context budget, and the handoff (Chapters 2, 4, and 5)."""
from __future__ import annotations

import json
import math
import sqlite3
from uuid import uuid4

from .checks import ALLOWED, validate_final
from .contracts import Access, Observation, Proposal, State
from .models import OPTIONS
from .store import checkpoint_state, load_incident, recall_memory

CHARS_PER_TOKEN = 3          # Chapter 4: a conservative estimate, so the budget errs toward refusing
USAGE: list[dict] = []       # one entry per model call: the raw material for cost per incident (Chapter 12)


class ContextOverflow(RuntimeError):
    def __init__(self, used: int, window: int, parts: dict):
        self.used, self.window, self.parts = used, window, parts
        super().__init__(f"needs {used} tokens, window is {window} {parts}")


def check_budget(parts: dict[str, str], window: int = OPTIONS["num_ctx"],
                 reserve: int = OPTIONS["num_predict"]) -> int:
    counts = {name: math.ceil(len(text) / CHARS_PER_TOKEN) for name, text in parts.items()}
    used = sum(counts.values()) + reserve
    if used > window:
        raise ContextOverflow(used, window, counts)
    return used


def assemble_context(state: State, knowledge, remaining: int) -> dict:
    """Only what this call needs, checked against the context window before it's sent."""
    context = {"agent": state.agent, "alert": state.alert.model_dump(),
               "observations": [o.model_dump() for o in state.observations],
               "available_tools": sorted(ALLOWED[state.agent]),
               "knowledge": knowledge or [], "calls_remaining": remaining}
    check_budget({k: json.dumps(v) for k, v in context.items()})
    return context


def playbook_question(state: State) -> str:
    device = "a known" if state.alert.device_known else "an unknown"
    return f"What should we do when a user signs in from a new country on {device} device?"


BINDERS = {   # tool -> the arguments the harness supplies from the alert; the model supplies none
    "ip_lookup": lambda s: (s.alert.source_ip,),
    "login_history": lambda s: (s.alert.user_id,),
    "get_user_context": lambda s: (s.alert.user_id,),
    "search_auth_logs": lambda s: (s.alert.user_id, s.alert.source_ip),
    "retrieve_playbook": lambda s: (playbook_question(s),),
}


def execute_tool(name: str, state: State, db, access: Access, tools: dict) -> Observation:
    """Rule R11's control: the tool must be the agent's, it runs once, and the harness binds its arguments."""
    if name not in ALLOWED[state.agent]:
        raise PermissionError("Tool not permitted")
    if name in {o.tool for o in state.observations}:
        raise ValueError("Duplicate request")
    if name == "recall_incidents":
        recall = tools.get("recall_incidents")   # Chapter 6 adds similar-incident search
        result = recall(state.alert, access) if recall else recall_memory(db, state.alert, access)
    else:
        result = tools[name](*BINDERS[name](state))
    if not isinstance(result, dict) or len(json.dumps(result)) > 16000:
        raise ValueError("Observation must be a small JSON object")
    return Observation(observation_id="obs-" + uuid4().hex, tool=name, content=result)


def run_agent(state: State, model, instructions: str, db, access: Access, tools: dict,
              max_steps: int = 7, max_tool_calls: int = 5, checkpoint=None, knowledge=None) -> State:
    calls = 0
    for _ in range(max_steps):
        try:
            context = assemble_context(state, knowledge, max_tool_calls - calls)
            raw = model(instructions, context)
            USAGE.append({"incident_id": state.alert.alert_id, "agent": state.agent,
                          "model": getattr(model, "name", type(model).__name__),
                          "input_tokens": math.ceil((len(instructions) + len(json.dumps(context))) / CHARS_PER_TOKEN),
                          "output_tokens": math.ceil(len(json.dumps(raw)) / CHARS_PER_TOKEN)})
            proposal = Proposal.model_validate(raw)
            if (proposal.tool is None) != (proposal.action == "FINAL"):
                raise ValueError("Invalid proposal")
            if proposal.action == "FINAL":
                validate_final(state, proposal.decision)
                state.decision, state.outcome = proposal.decision, "COMPLETED"
                return state
            if calls >= max_tool_calls:
                state.outcome = "BUDGET_HALT"
                return state
            calls += 1
            state.observations.append(execute_tool(proposal.tool, state, db, access, tools))
        except (ValueError, PermissionError, OSError, KeyError, sqlite3.Error, ContextOverflow):
            state.outcome = "REJECTED_OR_FAILED"
            return state
        if checkpoint is not None:
            checkpoint(state)
    state.outcome = "BUDGET_HALT"
    return state


def investigation_state(db, incident_id: str, access: Access) -> State | None:
    """Build Investigation's state from the shared record: Triage's accepted decision and tool results only."""
    record, _ = load_incident(db, incident_id, access)
    triage = record.stages.get("triage") if record else None
    if triage is None or triage.outcome != "COMPLETED":
        raise ValueError("Triage has not completed")
    if triage.decision.status != "NEEDS_INVESTIGATION":
        return None
    if "investigation" in record.stages:
        raise ValueError("Investigation already started")
    observations = [o.model_copy(deep=True) for o in record.observations if o.tool in {"ip_lookup", "login_history"}]
    observations.append(Observation(observation_id="handoff-" + uuid4().hex, tool="triage_handoff",
                                    content=triage.decision.model_dump()))
    return State(record.alert.model_copy(deep=True), "investigation", observations)


def run_persisted(state: State, model, instructions: str, db, access: Access, tools: dict, config_id: str,
                  knowledge=None):
    _, version = load_incident(db, state.alert.alert_id, access)
    if state.agent == "triage" and version:
        raise ValueError("Incident exists; choose a recovery path")
    latest = None

    def checkpoint(current):
        nonlocal version, latest
        version, latest = checkpoint_state(db, current, access, config_id, version)

    checkpoint(state)
    result = run_agent(state, model, instructions, db, Access(access.scope, can_read=access.can_read), tools,
                       checkpoint=checkpoint, knowledge=knowledge)
    checkpoint(result)
    return result, latest
