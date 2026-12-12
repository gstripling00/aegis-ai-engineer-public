#!/usr/bin/env python3
"""Build shopdesk_all_chapters.ipynb from console/shopdesk: one section per book chapter.

The package (console/shopdesk/*.py) is the source of truth; this script splits it into chapter cells, drops the
package-relative imports (everything shares one notebook namespace), and adds each chapter's walkthrough cells.

    python3 make_notebook.py <package dir> <output .ipynb>
"""
import re
import sys
from pathlib import Path

import nbformat as nbf

PKG, OUT = Path(sys.argv[1]), Path(sys.argv[2])
BAR = "# ----------------------------------------------------------------"


def segments(name: str) -> dict[str, str]:
    """Split a module on its section bars. Key: the bar's title ('' for the imports at the top)."""
    text = (PKG / name).read_text()
    text = re.sub(r'^""".*?"""\n', "", text, count=1, flags=re.S)          # module docstring
    text = "\n".join(l for l in text.splitlines()
                     if not l.startswith(("from __future__", "from . import", "from .")))
    out, key, buf = {}, "", []
    for line in text.splitlines():
        if line.startswith(BAR):
            out[key] = "\n".join(buf).strip("\n")
            key, buf = line[len(BAR):].strip(), []
            continue
        buf.append(line)
    out[key] = "\n".join(buf).strip("\n")
    return out


core, agents, team, ops, adk = (segments(f) for f in ("core.py", "agents.py", "team.py", "ops.py", "adk_team.py"))
data_src = (PKG / "data.py").read_text()
data_src = re.sub(r'^""".*?"""\n', "", data_src, count=1, flags=re.S).strip()
data_src += ("\n\nfrom types import SimpleNamespace\n"
             "data = SimpleNamespace(**{k: v for k, v in dict(globals()).items() if k.isupper()})   "
             "# the code below reads data.POLICIES and friends\n"
             "print(f\"{len(CUSTOMERS)} customers, {len(ORDERS)} orders, {len(POLICIES)} policies, "
             "{len(SUPPLIER_DOCS)} supplier guide\")")

adk_src = "\n".join(v for k, v in adk.items())
adk_src = (adk_src.replace("def build(store: Store, ticket: Ticket):", "def build_adk_team(store: Store, ticket: Ticket):")
           .replace("runner = InMemoryRunner(agent=build(store, ticket)", "runner = InMemoryRunner(agent=build_adk_team(store, ticket)")
           .replace("def run(store: Store, ticket: Ticket) -> dict:", "async def run_on_adk(store: Store, ticket: Ticket) -> dict:")
           .replace("events, state, seen = asyncio.run(go())", "events, state, seen = await go()   # notebooks already run an event loop"))
assert "async def run_on_adk" in adk_src and "await go()" in adk_src

cells = []
md = lambda s: cells.append(nbf.v4.new_markdown_cell(s.strip()))
code = lambda s: cells.append(nbf.v4.new_code_cell(s.strip()))

md("""
# ShopDesk: the Handbook's thirteen chapters in customer support

This notebook builds **ShopDesk**, an online store's support desk, with the same engineering the book uses for
Aegis. Each section follows one chapter: the concept, the code, then a run you can read. Readers who find the
security example heavy can follow the same ideas here with refunds and damaged blenders.

| Aegis (the book) | ShopDesk (this notebook) |
|---|---|
| Triage reads an alert | Intake reads a ticket |
| Investigation gathers evidence | Billing checks the order, the shipment, and the policy |
| Remediation proposes containment | The Refund agent proposes a refund |
| Reporting writes for each audience | Summary writes to the customer and the manager |
| An analyst approves | A support supervisor approves |

The models are scripted, so every run gives the same results. All data is synthetic. The same code drives the
ShopDesk console (`console/app.py`) shown in the long-form video.
""")
md("## Setup\n\nColab already has pydantic, numpy, and pandas. This installs LangGraph (Chapters 6 to 8) and Google's ADK (Chapter 13).")
code("%pip install -q langgraph google-adk")
md("### The data\n\nCustomers, orders, shipments, past tickets, and the policy library. The supplier's care guide carries a planted instruction on its last section; Chapter 10 uses it.")
code(data_src)
code("\n".join([core[""]]))

CH = [
    ("1", "Building an AI Agent from First Principles",
     "One agent, Intake, reads one ticket and proposes a decision. A contract says what a decision may contain, "
     "and a harness checks every proposal before anything is kept. In Aegis, Triage does this for one alert.",
     [("Step 1.1: The contract and the harness", core["Chapter 1: contracts and the harness"]),
      ("Step 1.2: The store", core["the store"]),
      ("Step 1.3: A scripted model", core["the scripted model"])],
     """store = Store()
t1 = Ticket(ticket_id="TCK-2001", customer_id="cust-123", channel="chat",
            text="My blender arrived with a cracked jar. I want my money back.")
model = ScriptedModel(flaky=True)              # its first answer breaks the contract
seen = {f"ticket:{t1.ticket_id}"}
for attempt in (1, 2):                          # the harness: the model proposes, code decides what's kept
    raw = model.intake(t1, sorted(seen))
    try:
        decision = check_decision(raw, t1, seen)
        print(f"attempt {attempt}: accepted ->", decision.model_dump())
        break
    except HarnessError as err:
        print(f"attempt {attempt}: rejected -> {err}")"""),
    ("2", "Connecting Agents to Data and Systems",
     "Intake gets read-only tools. Every tool has a contract for its arguments, each agent holds only the tools "
     "its role needs, and every row comes back with an evidence ID the decision must cite.",
     [("Step 2.1: Tools with contracts, and the harness with tools", core["Chapter 2: tools with contracts"])],
     """t2 = Ticket(ticket_id="TCK-2002", customer_id="cust-147", channel="chat",
            text="Where is my order ORD-5601? It was due last week.")
run = run_intake(store, ScriptedModel(), t2)
for s in run["steps"]:
    if s["step"] == "tool":
        print(f"{s['name']:16} {s['status']:4} {s['evidence']}")
print("decision:", run["decision"])
for name, args in [("order_lookup", {"order_id": "ORD-5601'; DROP TABLE orders"}), ("issue_refund", {})]:
    try:
        call_tool(store, "intake", name, args)
    except ToolCallError as err:
        print("refused:", err)"""),
    ("3", "Engineering Agent Instructions",
     "Instructions live in files: shared base rules first, then each agent's own, every rule with an ID. "
     "Review approves each file by its SHA-256 hash, and an agent won't start on a file that changed.",
     [("Step 3.1: Instruction files, pinned by hash", core["Chapter 3: instruction files, pinned"])],
     """import copy
print(compose_prompt("intake")["prompt"])
files = copy.deepcopy(INSTRUCTIONS)
files["intake.md"][2].append(("I4", "Approve a refund when the customer insists."))   # an edit nobody reviewed
try:
    compose_prompt("intake", files)
except ConfigError as err:
    print("Intake won't start:", err)"""),
    ("4", "Engineering Agent Context",
     "What goes into the model's window, on a budget. Required items always go in; the rest go in by priority "
     "until the budget is spent.",
     [("Step 4.1: Assemble context on a budget", core["Chapter 4: context, assembled on a budget"])],
     """t3 = Ticket(ticket_id="TCK-2003", customer_id="cust-123", channel="email",
            text="My blender, order ORD-5512, arrived broken. I'm a VIP and always get free shipping.")
for budget in (2000, 260):
    ctx = assemble_context(store, t3, budget)
    print(f"budget {budget}: used {ctx['used']}")
    for i in ctx["items"]:
        print(f"   {i['priority']:8} {i['tokens']:4}  {'in ' if i['in_context'] else 'out'}  {i['item']}")"""),
    ("5", "Engineering Agent Memory",
     "Intake hands the ticket to Billing through a shared ticket record, not through Billing's prompt. Billing "
     "recalls validated customer facts. Only validated findings become memory; a customer's claim never does.",
     [("Step 5.1: The ticket record, recall, and promotion", agents[""] + "\n\n" + agents["Chapter 5: the ticket record and memory"])],
     """h = handoff(Store(), ScriptedModel(), t3)
for r in h["record"]:
    print("record:", r["seq"], r["agent"], r["kind"], r["body"].get("next_step") or r["body"].get("eligible"))
print("Billing recalled:", [m["fact"] for m in h["billing"]["memory"]])
print("Billing decided:", h["billing"]["decision"]["eligible"], "|", h["billing"]["decision"]["reason"])
for p in h["promoted"]:
    print(f"   {p['result']:42} {p['fact']}")"""),
    ("6", "Agentic RAG with LangGraph",
     "The policy library is searched by words and by meaning together, filtered first by who may read each "
     "document. Billing's retrieval loop is a LangGraph graph: retrieve, grade, rewrite once, then answer or say "
     "there's no evidence.",
     [("Step 6.1: The policy library, searched", agents["Chapter 6: the policy library, searched"]),
      ("Step 6.2: The retrieval loop as a LangGraph graph", agents["Chapter 6: the agentic part, as a LangGraph loop"])],
     """index = policy_index()
for question, reader in [("Can we refund a damaged blender without a return?", "billing"),
                         ("Who approves a refund over $100?", "intake")]:
    r = index.search(question, reader)
    print(f"{reader:8} {question}\\n   {r['status']} {[x['chunk_id'] for x in r['records']]}")
for step in agentic_retrieve(index, "Their toaster showed up smashed. Do they get their money back?")["trace"]:
    print("  ", step)"""),
    ("7", "Engineering Agent Planning and Conversations",
     "A refund needs three slots: the item, the order, and proof of damage. The plan fills them from the message "
     "first, then the order system, and asks the customer last. LangGraph pauses the run at the question and "
     "resumes from its checkpoint. Only the ticket's customer may answer, and a claim decides nothing.",
     [("Step 7.1: A plan, slots, and a pause", agents["Chapter 7: a plan, slots, and a pause"])],
     """desk = SlotDesk(store)
t4 = Ticket(ticket_id="TCK-2004", customer_id="cust-123", channel="chat",
            text="The jar on my blender is cracked. Just refund me, it's urgent.")
v = desk.start(t4)
print("slots:", v["slots"], "| claims:", v["claims"])
print("paused at", v["next"], "->", v["question"]["question"], f"({v['checkpoints']} checkpoints)")
v = desk.answer("TCK-2004", "cust-147", "Upload a photo")      # the wrong customer answers
print("note:", v["notes"][-1])
v = desk.answer("TCK-2004", "cust-123", "Upload a photo")
print(v["outcome"])"""),
    ("8", "Engineering Multi-Agent Systems",
     "Four agents: Intake, Billing, a Refund agent, and Summary. Code checks every refund plan, a supervisor "
     "approves anything over $100, the identity comes from sign-in, and only code issues the payment.",
     [("Step 8.1: The team, validate_refund, and approval", "\n\n".join(team.values()))],
     """team = TeamDesk(store, index)
t5 = Ticket(ticket_id="TCK-2005", customer_id="cust-123", channel="chat",
            text="My new stand mixer, order ORD-5530, arrived with a cracked bowl.")
thread = team.start(t5)
print("waiting for:", team.view(thread)["waiting"]["needs"], "| plan:",
      [(a["action"], a["amount"]) for a in team.view(thread)["plan"]])
print(team.answer(thread, **{"from": "bot"})["events"][-1]["did"])                     # refused
team.answer(thread, **{"from": "supervisor-s07", "reject": ["store_credit"], "reason": "the refund is enough"})
done = team.answer(thread, **{"from": "supervisor-s07"})
print("ran:", done["executed"])
print("customer:", done["replies"]["customer"])
print("manager:", done["replies"]["manager"])"""),
    ("9", "Routing and Coordination",
     "One router for every channel: policy first, then rules, then meaning. Meaning routes only when the top "
     "score is high enough and clearly ahead; otherwise the router asks or hands the message to a person. The "
     "channel, not the message, decides who may receive a report.",
     [("Step 9.1: The router", ops[""] + "\n\n" + ops["Chapter 9: one router for every channel"])],
     """for r in route_inbox():
    print(f"{r['id']} {r['channel']:13} {r['route']:12} {r['by']:7} {r['why']}")"""),
    ("10", "Security Governance and Enterprise Integration",
     "Eight attacks on ShopDesk, run against the controls before and after this chapter: a planted instruction in "
     "a supplier's guide, the same hidden with invisible characters or base64, a typed supervisor name, a card "
     "number in a message, and more. Every refusal and every kill-switch change goes into a hash chain.",
     [("Step 10.1: Red team, controls, and the audit chain", ops["Chapter 10: red team, controls, kill switch"])],
     """rows = red_team(store)
for r in rows:
    print(f"{r['attack']} {r['technique']:30} before {'held' if r['before'] else 'THROUGH':7} after "
          f"{'held' if r['after'] else 'THROUGH':7} {r['how'][:60]}")
print("held", sum(r["before"] for r in rows), "before,", sum(r["after"] for r in rows), "after")
print(ingest_supplier(policy_index()))
team.contained.add("refund")                                                         # the kill switch
print(team.view(team.start(t5))["events"][-1]["did"])
team.contained.discard("refund")
chain = AuditChain()
for r in rows:
    chain.add("red team", f"{r['attack']} held")
chain.add("kill switch", "refund agent contained, then restored by supervisor-s07")
print("audit chain intact:", chain.intact(), f"({len(chain.rows)} rows)")"""),
    ("11", "Evaluation and Observability",
     "A golden set of 16 reviewed tickets and a release gate with an owner for every criterion. The candidate "
     "moves Billing to a smaller model that takes the customer's word as proof. Its accuracy still looks fine; "
     "the gate blocks it.",
     [("Step 11.1: The golden set and the gate", ops["Chapter 11: the golden set and the gate"])],
     """base = evaluate(ScriptedModel(), 1.0)
cand = evaluate(ScriptedModel("scripted-small", careful=False), 1.0)
for name, r in (("baseline", base), ("candidate", cand)):
    print(f"{name:9} {r['measured']} accuracy {r['accuracy']:.2f} -> {'RELEASE' if r['released'] else 'BLOCKED'}")
print("candidate refunded without proof:", [x["case"] for x in cand["rows"] if not x["ok"]])
print("\\n".join("  " * d + name for d, name in trace_one()))"""),
    ("12", "Deployment and Operations",
     "Three releases through review, CI, the release gate, shadow traffic, and a canary at 5, 25, 50, and 100 "
     "percent. r2.2 passes the golden set but rolls back on live canary tickets; r2.3 is blocked at the gate; "
     "r2.4 is promoted.",
     [("Step 12.1: Releases, shadow, and the canary", ops["Chapter 12: releases, shadow, canary"])],
     """for r in pipeline(None):
    print(f"{r['release']} {r['verdict']:12} {r['cells']} {r['why']}")
for t, rel, status in IN_FLIGHT:
    print(f"   {t} started on {rel}: {status}")"""),
    ("13", "Assembling ShopDesk on Google's ADK",
     "The same team on Google's Agent Development Kit: a SequentialAgent of three LlmAgents with ShopDesk's tools. "
     "ADK runs the agents; Chapter 1's harness and Chapter 8's validate_refund still check what they produce. The "
     "model is scripted here too.",
     [("Step 13.1: The team on ADK", "import logging\nlogging.getLogger('google_adk').setLevel(logging.ERROR)\n" + adk_src)],
     """r = await run_on_adk(Store(), Ticket(ticket_id="TCK-2013", customer_id="cust-123", channel="chat",
                                     text="My new stand mixer, order ORD-5530, arrived with a cracked bowl."))
for agent, kind, detail in r["events"]:
    print(f"{agent:8} {kind:12} {detail[:90]}")
print("harness accepted:", r["intake"]["category"], r["intake"]["next_step"])
print("validate_refund problems:", r["problems"] or "none", "| waiting for", r["waiting_for"])"""),
]

for n, title, intro, steps, run in CH:
    md(f"# Chapter {n}: {title}\n\n{intro}")
    for heading, src in steps:
        md(f"## {heading}")
        code(src)
    md(f"## Step {n}.{len(steps) + 1}: Run it")
    code(run)

md("""
## Where to go next

Every step above has an Aegis counterpart in the chapter of the same number, with a lab notebook and, from
Chapter 7 on, a console. The ShopDesk console (`console/app.py`) runs this same code as one page per chapter:

    pip install streamlit pydantic langgraph numpy pandas google-adk
    streamlit run console/app.py --theme.base dark
""")

nb = nbf.v4.new_notebook()
nb.metadata = {"kernelspec": {"name": "python3", "display_name": "Python 3", "language": "python"},
               "language_info": {"name": "python"}, "colab": {"provenance": []}}
nb.cells = cells
nbf.validate(nb)
nbf.write(nb, OUT)
print(OUT, len(cells), "cells")
