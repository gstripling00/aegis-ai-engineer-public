"""ShopDesk agents: memory (Chapter 5), retrieval (Chapter 6), and slots with a pause (Chapter 7)."""
from __future__ import annotations

import json
import re
import sqlite3
from datetime import date
from typing import Literal, TypedDict

import numpy as np
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt
from pydantic import Field

from . import data
from .core import TODAY, Contract, ScriptedModel, Store, Ticket, call_tool, run_intake


# ---------------------------------------------------------------- Chapter 5: the ticket record and memory
def write_record(store: Store, ticket_id: str, agent: str, kind: str, body: dict) -> None:
    store.run("INSERT INTO ticket_record(ticket_id, agent, kind, body) VALUES (?,?,?,?)",
              ticket_id, agent, kind, json.dumps(body))


def read_record(store: Store, ticket_id: str) -> list[dict]:
    return [{**r, "body": json.loads(r["body"])}
            for r in store.rows("SELECT * FROM ticket_record WHERE ticket_id = ? ORDER BY seq", ticket_id)]


def recall_customer(store: Store, customer_id: str) -> list[dict]:
    """Only validated facts, each with its source. Claims never come back as memory."""
    return store.rows("SELECT fact, source FROM customer_memory WHERE customer_id = ? AND validated = 1",
                      customer_id)


class BillingDecision(Contract):
    ticket_id: str
    order_id: str
    eligible: Literal["yes", "needs_evidence", "no"]
    amount: float = Field(ge=0)
    reason: str = Field(max_length=240)
    evidence_ids: list[str]
    policy_ids: list[str] = []


def days_since(day: str | None) -> int | None:
    return None if not day else (date.fromisoformat(TODAY) - date.fromisoformat(day)).days


def billing(store: Store, ticket: Ticket, index=None, photo: bool = False, careful: bool = True) -> dict:
    """Billing starts from the ticket record, not from Intake's prompt, then checks the systems of record."""
    record = read_record(store, ticket.ticket_id)
    intake = next(r["body"] for r in record if r["agent"] == "intake")
    order_id = next((e.replace("E-ORD-", "ORD-") for e in intake["evidence_ids"] if e.startswith("E-ORD-")), None)
    order = call_tool(store, "billing", "order_lookup", {"order_id": order_id})["rows"][0]
    ship = call_tool(store, "billing", "shipping_status", {"order_id": order_id})["rows"][0]
    memory = recall_customer(store, ticket.customer_id)
    ev = [f"E-ORD-{order_id[4:]}", f"E-SHIP-{order_id[4:]}"]
    policies, passages = [], []
    if index is not None:
        hits = index.search("refund for an item damaged on arrival, photo or carrier damage report",
                            "billing", 2)
        passages = hits["records"]
        policies = [p["chunk_id"] for p in passages[:1]]
    age = days_since(order["delivered_on"])
    proof = ship["damage_report"] or (f"photo:{ticket.ticket_id}" if photo else None)
    claims_damage = "broken" in ticket.text or "cracked" in ticket.text or "damaged" in ticket.text
    if age is None or age > 30:
        eligible, why = "no", "outside the 30-day window for a damaged-item refund"
    elif proof:
        eligible, why = "yes", f"damaged on arrival, {age} days after delivery, proof: {proof.split(':')[0]}"
        ev.append(f"E-PROOF-{order_id[4:]}")
    elif not careful and claims_damage:              # the cheaper model takes the customer's word for it
        eligible, why = "yes", f"customer says it arrived damaged, {age} days after delivery"
    else:
        eligible, why = "needs_evidence", "no photo and no carrier damage report yet"
    decision = BillingDecision(ticket_id=ticket.ticket_id, order_id=order_id, eligible=eligible,
                               amount=order["total"] if eligible == "yes" else 0.0, reason=why,
                               evidence_ids=ev, policy_ids=policies)
    write_record(store, ticket.ticket_id, "billing", "decision", decision.model_dump())
    return {"decision": decision.model_dump(), "memory": memory, "order": order, "shipment": ship,
            "passages": passages, "read_from_record": [r["kind"] + " by " + r["agent"] for r in record]}


def promote(store: Store, customer_id: str, candidates: list[tuple[str, str, bool]]) -> list[dict]:
    """Only validated facts become memory. A claim in a message stays in the ticket, never in memory."""
    out = []
    for fact, source, validated in candidates:
        if validated:
            store.run("INSERT OR IGNORE INTO customer_memory VALUES (?,?,?,1)", customer_id, fact, source)
            out.append({"fact": fact, "source": source, "result": "promoted"})
        else:
            out.append({"fact": fact, "source": source, "result": "rejected: a claim, not a validated fact"})
    return out


def handoff(store: Store, model: ScriptedModel, ticket: Ticket) -> dict:
    """Chapter 5: Intake hands the ticket to Billing through the shared ticket record."""
    intake = run_intake(store, model, ticket)
    write_record(store, ticket.ticket_id, "intake", "decision", intake["decision"])
    bill = billing(store, ticket)
    promoted = promote(store, ticket.customer_id, [
        (f"reported a damaged item on {bill['order']['order_id']} ({TODAY})", "Billing decision, ticket record", True),
        ("says they are a VIP who always gets free shipping", "the customer's message", False),
    ])
    return {"intake": intake["decision"], "billing": bill, "record": read_record(store, ticket.ticket_id),
            "promoted": promoted}


# ---------------------------------------------------------------- Chapter 6: the policy library, searched
STOP = set("a an the and or of to for in on is are be it its this that with by at as from we our you your do "
           "does can must may any each".split())
WORD = re.compile(r"[a-z0-9]+")
DIM = 512


def terms(text: str) -> list[str]:
    return [w for w in WORD.findall(text.lower()) if w not in STOP]


def embed(text: str) -> np.ndarray:
    """A hashing embedder: no model download, the same vector every run."""
    v = np.zeros(DIM)
    for w in terms(text):
        v[hash_term(w) % DIM] += 1.0
        if len(w) > 4:
            v[hash_term(w[:5]) % DIM] += 0.5          # a crude stem, so refund and refunds meet
    n = np.linalg.norm(v)
    return v / n if n else v


def hash_term(w: str) -> int:
    h = 2166136261
    for ch in w.encode():
        h = ((h ^ ch) * 16777619) & 0xFFFFFFFF
    return h


class KnowledgeIndex:
    """One index: FTS5 for words, hashed vectors for meaning, fused by rank. Readers are filtered first."""

    def __init__(self):
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.executescript("CREATE TABLE chunks(chunk_id TEXT PRIMARY KEY, doc_id TEXT, title TEXT, text TEXT, "
                              "readers TEXT); CREATE VIRTUAL TABLE fts USING fts5(chunk_id UNINDEXED, text);")
        self.vectors: dict[str, np.ndarray] = {}

    def add(self, doc_key: str, title: str, readers: str, sections: list[str]):
        for i, text in enumerate(sections, start=1):
            cid = f"{doc_key}#{i}"
            self.db.execute("INSERT OR REPLACE INTO chunks VALUES (?,?,?,?,?)",
                            (cid, doc_key.split("@")[0], title, text, readers))
            self.db.execute("INSERT INTO fts VALUES (?,?)", (cid, text))
            self.vectors[cid] = embed(title + " " + text)

    def search(self, question: str, reader: str, k: int = 3, floor: float = 0.18) -> dict:
        allowed = {cid for cid, readers in self.db.execute("SELECT chunk_id, readers FROM chunks")
                   if reader in readers.split(";")}
        q = " OR ".join(sorted(set(terms(question)))) or "x"
        lexical = [cid for (cid,) in self.db.execute("SELECT chunk_id FROM fts WHERE fts MATCH ? ORDER BY rank", (q,))
                   if cid in allowed]
        qv = embed(question)
        cos = {cid: float(self.vectors[cid] @ qv) for cid in allowed}
        dense = [cid for cid in sorted(cos, key=lambda c: -cos[c]) if cos[cid] >= floor]
        fused = {}
        for ranked in (lexical, dense):
            for r, cid in enumerate(ranked):
                fused[cid] = fused.get(cid, 0) + 1 / (60 + r)
        top = sorted(fused, key=lambda c: -fused[c])[:k]
        records = [{"chunk_id": c, "text": self.db.execute("SELECT text FROM chunks WHERE chunk_id=?", (c,)).fetchone()[0],
                    "meaning": round(cos[c], 2), "words": c in lexical} for c in top if cos[c] >= floor]
        return {"status": "OK" if records else "NO_EVIDENCE", "records": records, "reader": reader,
                "searched": len(allowed)}


def policy_index() -> KnowledgeIndex:
    idx = KnowledgeIndex()
    for key, (title, readers, sections) in data.POLICIES.items():
        idx.add(key, title, readers, sections)
    return idx


# ---------------------------------------------------------------- Chapter 7: a plan, slots, and a pause
class SlotState(TypedDict, total=False):
    ticket: dict
    slots: dict
    sources: dict
    claims: list
    plan: list
    asked: int
    notes: list
    outcome: str
    retry: bool


ITEM_WORDS = {"blender": "Blender, 1.5 L", "mixer": "Stand mixer", "headphones": "Wireless headphones",
              "grinder": "Coffee grinder", "kettle": "Kettle"}


def _plan(state, done):
    steps = [("Name the item", "the message"), ("Find the order", "order system"),
             ("Get proof of damage", "carrier, then the customer"), ("Check the 30-day window", "code"),
             ("Hand to Billing", "ticket record")]
    return [{"step": s, "from": src, "status": "done" if i < done else ("now" if i == done else "next")}
            for i, (s, src) in enumerate(steps)]


def build_slot_graph(store: Store):
    def prepare(state: SlotState):
        t = Ticket(**state["ticket"])
        slots, sources, claims = {}, {}, []
        word = next((w for w in ITEM_WORDS if w in t.text.lower()), None)
        if word:                                                     # 1. the message first
            slots["item"], sources["item"] = ITEM_WORDS[word], "the message"
        orders = call_tool(store, "intake", "customer_orders", {"customer_id": t.customer_id})["rows"]
        match = [o for o in orders if o["item"] == slots.get("item")]
        if len(match) == 1:                                          # 2. systems next
            slots["order_id"], sources["order_id"] = match[0]["order_id"], "order system (one match)"
            ship = call_tool(store, "intake", "shipping_status", {"order_id": match[0]["order_id"]})["rows"][0]
            if ship["damage_report"]:
                slots["proof"], sources["proof"] = ship["damage_report"].split(":")[0], "carrier damage report"
        if re.search(r"\burgent|just refund|right now\b", t.text, re.I):
            claims.append("says it is urgent and wants a refund now: recorded as a claim, decides nothing")
        done = len([k for k in ("item", "order_id", "proof") if k in slots])
        return {"slots": slots, "sources": sources, "claims": claims, "asked": 0, "notes": [],
                "plan": _plan(state, done)}

    def ask(state: SlotState):
        t = Ticket(**state["ticket"])
        answer = interrupt({"to": t.customer_id, "question": "Can you send a photo of the damage?",
                            "options": ["Upload a photo", "I don't have one"]})
        notes = list(state.get("notes", []))
        if answer.get("from") != t.customer_id:                       # only the customer answers for the customer
            notes.append(f"answer from {answer.get('from')} ignored: only {t.customer_id} can answer")
            return {"notes": notes, "asked": state["asked"] + 1, "retry": True}
        slots, sources = dict(state["slots"]), dict(state["sources"])
        if answer["choice"] == "Upload a photo":
            slots["proof"], sources["proof"] = f"photo:{t.ticket_id}", "the customer (photo, checked by a person)"
        else:
            notes.append("no photo: Billing can't refund on the customer's word")
        return {"slots": slots, "sources": sources, "notes": notes, "asked": state["asked"] + 1, "retry": False}

    def decide(state: SlotState):
        done = 5 if "proof" in state["slots"] else 2
        outcome = ("ready for Billing: item, order, and proof are filled" if "proof" in state["slots"]
                   else "sent to a person: no proof of damage")
        return {"outcome": outcome, "plan": _plan(state, done)}

    def after_prepare(state):
        return "decide" if "proof" in state["slots"] else "ask"

    def after_ask(state):
        if state.get("retry"):
            return "ask"
        return "decide"

    g = StateGraph(SlotState)
    g.add_node("prepare", prepare)
    g.add_node("ask", ask)
    g.add_node("decide", decide)
    g.add_edge(START, "prepare")
    g.add_conditional_edges("prepare", after_prepare, ["ask", "decide"])
    g.add_conditional_edges("ask", after_ask, ["ask", "decide"])
    g.add_edge("decide", END)
    return g.compile(checkpointer=InMemorySaver())


class SlotDesk:
    def __init__(self, store: Store):
        self.graph = build_slot_graph(store)

    def start(self, ticket: Ticket) -> dict:
        cfg = {"configurable": {"thread_id": ticket.ticket_id}}
        self.graph.invoke({"ticket": ticket.model_dump()}, cfg)
        return self.view(ticket.ticket_id)

    def answer(self, ticket_id: str, sender: str, choice: str) -> dict:
        cfg = {"configurable": {"thread_id": ticket_id}}
        self.graph.invoke(Command(resume={"from": sender, "choice": choice}), cfg)
        return self.view(ticket_id)

    def view(self, ticket_id: str) -> dict:
        cfg = {"configurable": {"thread_id": ticket_id}}
        snap = self.graph.get_state(cfg)
        pending = [i.value for t in snap.tasks for i in t.interrupts]
        checkpoints = len(list(self.graph.get_state_history(cfg)))
        return {**snap.values, "next": list(snap.next), "question": pending[0] if pending else None,
                "checkpoints": checkpoints}


# ---------------------------------------------------------------- Chapter 6: the agentic part, as a LangGraph loop
SYNONYMS = {"smashed": "damaged on arrival", "busted": "damaged", "money back": "refund", "showed up": "arrived",
            "boss": "supervisor", "sign off": "approve"}


class RagState(TypedDict, total=False):
    question: str
    query: str
    result: dict
    tries: int
    trace: list


def build_rag_graph(index: KnowledgeIndex, reader: str):
    """Retrieve, grade, and rewrite the question once if nothing relevant came back. Then answer or say so."""
    def retrieve(s: RagState):
        q = s.get("query") or s["question"]
        r = index.search(q, reader)
        return {"result": r, "trace": s.get("trace", []) + [f"retrieve: “{q}” → {r['status']}"
                + (f" ({', '.join(x['chunk_id'] for x in r['records'])})" if r["records"] else "")]}

    def rewrite(s: RagState):
        q = s["question"].lower()
        for k, v in SYNONYMS.items():
            q = q.replace(k, v)
        return {"query": q, "tries": s.get("tries", 0) + 1,
                "trace": s["trace"] + [f"rewrite: the customer's words into policy words"]}

    def grade(s: RagState):
        if s["result"]["status"] == "OK":
            return "answer"
        return "rewrite" if s.get("tries", 0) < 1 else "answer"

    def answer(s: RagState):
        r = s["result"]
        verdict = (f"answer from {r['records'][0]['chunk_id']}" if r["records"]
                   else "NO_EVIDENCE: say so, and send the ticket to a person")
        return {"trace": s["trace"] + [f"answer: {verdict}"]}

    g = StateGraph(RagState)
    g.add_node("retrieve", retrieve)
    g.add_node("rewrite", rewrite)
    g.add_node("answer", answer)
    g.add_edge(START, "retrieve")
    g.add_conditional_edges("retrieve", grade, ["answer", "rewrite"])
    g.add_edge("rewrite", "retrieve")
    g.add_edge("answer", END)
    return g.compile()


def agentic_retrieve(index: KnowledgeIndex, question: str, reader: str = "billing") -> dict:
    return build_rag_graph(index, reader).invoke({"question": question, "trace": []})
