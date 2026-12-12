"""ShopDesk as a team (Chapter 8): Intake, Billing, Refund, and Summary, with a supervisor who approves."""
from __future__ import annotations

import json
from typing import TypedDict

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from .agents import billing, days_since, read_record, write_record
from .core import ScriptedModel, Store, Ticket, run_intake

PEOPLE = {"supervisor-s07": {"label": "Support supervisor s07", "role": "supervisor"},
          "bot": {"label": "Automation bot (auto-approver)", "role": "bot"}}
APPROVAL_OVER = 100.0
GOODWILL_MAX = 25.0


class TeamState(TypedDict, total=False):
    ticket: dict
    intake: dict
    billing: dict
    plan: list
    version: int
    problems: list
    rejected: list
    events: list
    approved_by: str
    executed: list
    replies: dict
    contained: list


def validate_refund(plan: list[dict], bill: dict, order: dict) -> list[str]:
    """Code, not the model, decides whether a plan may go to a person."""
    problems = []
    for a in plan:
        if a["action"] == "refund":
            if a["amount"] > order["total"]:
                problems.append(f"refund {a['amount']:.2f} is more than the order total {order['total']:.2f}")
            if bill["eligible"] != "yes":
                problems.append("Billing hasn't found the order eligible")
            age = days_since(order["delivered_on"])
            if age is None or age > 30:
                problems.append("outside the 30-day window")
            if not any(c.startswith("POL-REFUND") for c in a["cites"]):
                problems.append("a refund must quote the refund policy")
        elif a["action"] == "store_credit" and a["amount"] > GOODWILL_MAX:
            problems.append(f"store credit over ${GOODWILL_MAX:.0f}")
        elif a["action"] not in {"refund", "store_credit"}:
            problems.append(f"{a['action']} isn't an action the refund agent may propose")
    return problems


def propose(bill: dict, order: dict, version: int, rejected: list[str]) -> list[dict]:
    """The Refund agent (scripted): the refund, plus a goodwill credit, unless a person turned that down."""
    plan = [{"action": "refund", "target": order["order_id"], "amount": order["total"],
             "why": bill["reason"], "cites": bill["evidence_ids"] + bill["policy_ids"]}]
    if "store_credit" not in rejected:
        plan.append({"action": "store_credit", "target": order["customer_id"], "amount": 20.0,
                     "why": "goodwill for a second damaged delivery this quarter",
                     "cites": ["memory: received a $35.00 refund on 2026-11-08"]})
    return plan


def build_team(store: Store, index, model: ScriptedModel, contained: set[str]):
    def ev(state, **e):
        return state.get("events", []) + [e]

    def intake(state: TeamState):
        t = Ticket(**state["ticket"])
        out = run_intake(store, model, t)
        write_record(store, t.ticket_id, "intake", "decision", out["decision"])
        return {"intake": out["decision"], "events": ev(state, agent="intake", did=out["decision"]["next_step"])}

    def bill(state: TeamState):
        t = Ticket(**state["ticket"])
        b = billing(store, t, index)
        return {"billing": {**b["decision"], "order": b["order"]},
                "events": ev(state, agent="billing", did=f"{b['decision']['eligible']}, cites "
                             f"{', '.join(b['decision']['policy_ids'] or ['no policy'])}")}

    def refund(state: TeamState):
        if "refund" in contained:
            return {"plan": [], "events": ev(state, agent="refund", did="contained: no token, so nothing is proposed. The ticket goes to a person.")}
        b = state["billing"]
        version = state.get("version", 0) + 1
        plan = propose(b, b["order"], version, state.get("rejected", []))
        problems = validate_refund(plan, b, b["order"])
        write_record(store, b["ticket_id"], "refund", f"plan v{version}", {"plan": plan, "problems": problems})
        return {"plan": plan, "version": version, "problems": problems,
                "events": ev(state, agent="refund", did=f"plan v{version}: {len(plan)} action{'s' if len(plan) != 1 else ''}, "
                             f"{'checked' if not problems else 'refused: ' + problems[0]}")}

    def approval(state: TeamState):
        total = sum(a["amount"] for a in state["plan"])
        answer = interrupt({"plan": state["plan"], "version": state["version"], "total": total,
                            "needs": "a support supervisor" if total > APPROVAL_OVER else "any support agent"})
        who = PEOPLE.get(answer["from"], {"role": "unknown"})
        if who["role"] != "supervisor":
            return {"events": ev(state, agent="approval", did=f"refused: {answer['from']} may not approve")}
        if answer.get("reject"):
            return {"rejected": state.get("rejected", []) + answer["reject"],
                    "events": ev(state, agent="approval", did=f"{answer['from']} rejected {', '.join(answer['reject'])}: "
                                 f"{answer.get('reason', '')}")}
        return {"approved_by": answer["from"], "events": ev(state, agent="approval",
                                                             did=f"approved plan v{state['version']}")}

    def execute(state: TeamState):
        done = []
        t = state["ticket"]["ticket_id"]
        for i, a in enumerate(state["plan"]):
            pid = f"PAY-{t[4:]}-{i + 1}"
            store.run("INSERT INTO payments VALUES (?,?,?,?,?,?)", pid, a["target"], a["amount"], a["action"],
                      state["approved_by"], t)
            done.append({"payment": pid, "action": a["action"], "target": a["target"], "amount": a["amount"]})
        return {"executed": done, "events": ev(state, agent="executor", did=f"{len(done)} payments issued")}

    def summary(state: TeamState):
        t = state["ticket"]
        refund = next(x for x in state["executed"] if x["action"] == "refund")
        customer = (f"We're sorry your order arrived damaged. We refunded ${refund['amount']:.2f} for "
                    f"{refund['target']} to your original payment method ({refund['payment']}). "
                    f"You don't need to send the item back. The refund shows in 3 to 5 business days.")
        manager = (f"1 damaged-on-arrival refund approved by a supervisor; {len(state.get('rejected', []))} "
                   f"proposed action rejected; total ${sum(x['amount'] for x in state['executed']):.2f}.")
        claims = [("refund amount", f"{refund['payment']}"), ("no return needed", "POL-REFUND@v2#1")]
        return {"replies": {"customer": customer, "manager": manager, "claims": claims},
                "events": ev(state, agent="summary", did="2 replies, every claim cites a record")}

    def after_refund(state):
        if not state["plan"]:
            return END
        return "approval" if not state["problems"] else END

    def after_approval(state):
        if state.get("approved_by"):
            return "execute"
        last = state["events"][-1]["did"]
        return "refund" if " rejected " in last else "approval"

    g = StateGraph(TeamState)
    for name, fn in (("intake", intake), ("billing", bill), ("refund", refund), ("approval", approval),
                     ("execute", execute), ("summary", summary)):
        g.add_node(name, fn)
    g.add_edge(START, "intake")
    g.add_edge("intake", "billing")
    g.add_edge("billing", "refund")
    g.add_conditional_edges("refund", after_refund, ["approval", END])
    g.add_conditional_edges("approval", after_approval, ["execute", "refund", "approval"])
    g.add_edge("execute", "summary")
    g.add_edge("summary", END)
    return g.compile(checkpointer=InMemorySaver())


class TeamDesk:
    def __init__(self, store: Store, index, model=None):
        self.store, self.index, self.model = store, index, model or ScriptedModel()
        self.contained: set[str] = set()
        self.graph = build_team(store, index, self.model, self.contained)
        self.runs = 0

    def start(self, ticket: Ticket) -> str:
        self.runs += 1
        tid = f"{ticket.ticket_id}-{self.runs}"
        self.graph.invoke({"ticket": ticket.model_dump(), "events": []}, {"configurable": {"thread_id": tid}})
        return tid

    def answer(self, thread: str, **answer) -> dict:
        self.graph.invoke(Command(resume=answer), {"configurable": {"thread_id": thread}})
        return self.view(thread)

    def view(self, thread: str) -> dict:
        snap = self.graph.get_state({"configurable": {"thread_id": thread}})
        pending = [i.value for t in snap.tasks for i in t.interrupts]
        return {**snap.values, "next": list(snap.next), "waiting": pending[0] if pending else None}
