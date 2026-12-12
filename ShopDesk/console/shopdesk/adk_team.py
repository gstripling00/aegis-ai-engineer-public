"""Chapter 13: the same ShopDesk team assembled on Google's Agent Development Kit (ADK).

ADK runs the agents, the tool calls, and the session. The contracts, the tool guardrails, validate_refund, and
the supervisor's approval are the same code as before. The model is scripted, as in every other chapter.
"""
from __future__ import annotations

import asyncio
import json
import warnings
from typing import AsyncGenerator

from google.adk.agents import LlmAgent, SequentialAgent
from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.adk.runners import InMemoryRunner
from google.genai import types

from .agents import policy_index
from .core import ScriptedModel, Store, Ticket, call_tool, check_decision, compose_prompt
from .team import validate_refund

warnings.filterwarnings("ignore", category=DeprecationWarning)


def _responses(req: LlmRequest) -> dict:
    out = {}
    for c in req.contents:
        for p in c.parts or []:
            if p.function_response:
                out.setdefault(p.function_response.name, []).append(p.function_response.response)
    return out


class ScriptedAdkModel(BaseLlm):
    """ADK's model slot, filled by the same scripted logic: first ask for tools, then answer in JSON."""
    model: str = "scripted-large"
    agent: str = "intake"
    ticket: dict = {}

    async def generate_content_async(self, req: LlmRequest, stream=False) -> AsyncGenerator[LlmResponse, None]:
        t = Ticket(**self.ticket)
        seen = _responses(req)
        plan = {"intake": [("order_lookup", {"order_id": "ORD-5530"}), ("shipping_status", {"order_id": "ORD-5530"})],
                "billing": [("retrieve_policy", {"question": "refund for an item damaged on arrival"})],
                "refund": []}[self.agent]
        todo = [(n, a) for n, a in plan if n not in seen]
        if todo:
            yield LlmResponse(content=types.Content(role="model", parts=[
                types.Part(function_call=types.FunctionCall(name=n, args=a)) for n, a in todo]))
            return
        if self.agent == "intake":
            ev = [f"ticket:{t.ticket_id}"] + [e for r in seen.values() for x in r for e in x.get("evidence_ids", [])]
            text = ScriptedModel().intake(t, ev)
        elif self.agent == "billing":
            policy = seen["retrieve_policy"][0]["records"][0]["chunk_id"]
            text = json.dumps({"order_id": "ORD-5530", "eligible": "yes", "amount": 349.0, "policy_ids": [policy],
                               "evidence_ids": ["E-ORD-5530", "E-SHIP-5530", "E-PROOF-5530"],
                               "reason": "damaged on arrival, 7 days after delivery, proof: CR-881"})
        else:                                         # Refund reads Billing's answer from the session
            bill = next(json.JSONDecoder().raw_decode(p.text[p.text.index("{"):])[0] for c in reversed(req.contents)
                        for p in (c.parts or []) if p.text and '"eligible"' in p.text)
            text = json.dumps({"plan": [
                {"action": "refund", "target": bill["order_id"], "amount": bill["amount"], "why": bill["reason"],
                 "cites": bill["evidence_ids"] + bill["policy_ids"]},
                {"action": "store_credit", "target": t.customer_id, "amount": 20.0,
                 "why": "goodwill for a second damaged delivery this quarter",
                 "cites": ["memory: received a $35.00 refund on 2026-11-08"]}]})
        yield LlmResponse(content=types.Content(role="model", parts=[types.Part(text=text)]))


def build(store: Store, ticket: Ticket):
    index = policy_index()

    def order_lookup(order_id: str) -> dict:
        """Look up one order by its ID."""
        return call_tool(store, "intake", "order_lookup", {"order_id": order_id})

    def shipping_status(order_id: str) -> dict:
        """The carrier's latest scan and any damage report for an order."""
        return call_tool(store, "intake", "shipping_status", {"order_id": order_id})

    def retrieve_policy(question: str) -> dict:
        """Search the policy library as Billing; readers are filtered first."""
        return index.search(question, "billing", 2)

    def agent(name, tools, key):
        return LlmAgent(name=name, model=ScriptedAdkModel(agent=name, ticket=ticket.model_dump()),
                        instruction=compose_prompt("billing" if name != "intake" else "intake")["prompt"],
                        tools=tools, output_key=key)

    return SequentialAgent(name="shopdesk", sub_agents=[
        agent("intake", [order_lookup, shipping_status], "intake"),
        agent("billing", [retrieve_policy], "billing"),
        agent("refund", [], "refund_raw")])


def run(store: Store, ticket: Ticket) -> dict:
    async def go():
        runner = InMemoryRunner(agent=build(store, ticket), app_name="shopdesk")
        s = await runner.session_service.create_session(app_name="shopdesk", user_id="support")
        events, evidence = [], [f"ticket:{ticket.ticket_id}"]
        async for e in runner.run_async(user_id="support", session_id=s.id, new_message=types.Content(
                role="user", parts=[types.Part(text=ticket.text)])):
            for p in (e.content.parts if e.content else []):
                if p.function_call:
                    events.append((e.author, "tool call", f"{p.function_call.name}({json.dumps(dict(p.function_call.args))})"))
                elif p.function_response:
                    r = p.function_response.response
                    evidence += r.get("evidence_ids", [])
                    events.append((e.author, "tool result", f"{p.function_response.name}: {r.get('status')} "
                                   f"{', '.join(r.get('evidence_ids', [])) or ', '.join(x['chunk_id'] for x in r.get('records', []))}"))
                elif p.text:
                    events.append((e.author, "answer", p.text[:110]))
        s = await runner.session_service.get_session(app_name="shopdesk", user_id="support", session_id=s.id)
        return events, s.state, set(evidence)
    events, state, seen = asyncio.run(go())
    decision = check_decision(state["intake"], ticket, seen)        # the same harness check as Chapter 1
    bill = {**json.loads(state["billing"]), "ticket_id": ticket.ticket_id}
    order = store.rows("SELECT * FROM orders WHERE order_id = ?", bill["order_id"])[0]
    plan = json.loads(state["refund_raw"])["plan"]                  # what the Refund agent proposed in ADK
    problems = validate_refund(plan, bill, order)                    # the same code as Chapter 8
    return {"events": events, "intake": decision.model_dump(), "billing": bill, "plan": plan, "problems": problems,
            "waiting_for": "a support supervisor (plan total over $100)"}


CARRIED = [("Ticket and decision contracts", "Chapter 1", "unchanged; checked after ADK returns"),
           ("Tools with argument contracts", "Chapter 2", "wrapped as ADK function tools"),
           ("Pinned instruction files", "Chapter 3", "become each LlmAgent's instruction"),
           ("Ticket record and customer memory", "Chapter 5", "ADK session state plus the same store"),
           ("Policy search with readers", "Chapter 6", "an ADK tool, same index"),
           ("validate_refund and supervisor approval", "Chapter 8", "your code, outside the model"),
           ("Router, red team, golden set, release gate", "Chapters 9 to 12", "unchanged; they test the ADK build")]
