"""ShopDesk console: customer support built with the same engineering as Aegis, one page per book chapter.

    streamlit run app.py --theme.base dark

Every result on these pages comes from running the code in the shopdesk package. The models are scripted, so
each run gives the same results.
"""
import copy
import json
import logging
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).parent))
logging.getLogger("google_adk").setLevel(logging.ERROR)
from shopdesk import data                                   # noqa: E402
from shopdesk.agents import SlotDesk, agentic_retrieve, handoff, policy_index  # noqa: E402
from shopdesk.core import (INSTRUCTIONS, PINNED, ConfigError, ScriptedModel, Store, Ticket, ToolCallError,  # noqa: E402
                           assemble_context, call_tool, compose_prompt, render, run_intake)
from shopdesk import ops                                    # noqa: E402
from shopdesk.team import PEOPLE, TeamDesk                  # noqa: E402

st.set_page_config(page_title="ShopDesk", layout="wide")
NAVY, TEAL, AMBER, GRAY, INK = "#1F3A5F", "#4DB6A9", "#F2D27A", "#C9CED6", "#1B1F24"

CHAPTERS = [
    ("1", "Building an AI Agent from First Principles", "One agent, a contract, and a harness that checks the model's answer."),
    ("2", "Connecting Agents to Data and Systems", "Tools with contracts, and evidence IDs for every row."),
    ("3", "Engineering Agent Instructions", "Instruction files, versioned and pinned by hash."),
    ("4", "Engineering Agent Context", "What goes into the model's window, on a budget."),
    ("5", "Engineering Agent Memory", "A shared ticket record, and memory that holds only validated facts."),
    ("6", "Agentic RAG with LangGraph", "Searching the policy library, filtered by who may read it."),
    ("7", "Engineering Agent Planning and Conversations", "A plan, slots, and a pause to ask the customer."),
    ("8", "Engineering Multi-Agent Systems", "Four agents, and a supervisor who approves what runs."),
    ("9", "Routing and Coordination", "One router for every channel: policy, rules, then meaning."),
    ("10", "Security Governance and Enterprise Integration", "A red team, the controls that stop it, and a kill switch."),
    ("11", "Evaluation and Observability", "A golden set and a release gate with an owner for every criterion."),
    ("12", "Deployment and Operations", "Shadow traffic, a canary, and a rollback nobody has to start."),
    ("13", "Assembling ShopDesk on Google's ADK", "The same team on another framework. Your checks carry over."),
]
AEGIS = {"1": "Aegis: Triage reads one alert.", "2": "Aegis: ip_lookup and login_history.",
         "3": "Aegis: base.md and triage.md.", "4": "Aegis: the alert, the evidence, the playbooks.",
         "5": "Aegis: the incident record and Investigation.", "6": "Aegis: playbooks and runbooks.",
         "7": "Aegis: the employee's report and one question.", "8": "Aegis: Triage, Investigation, Remediation, Reporting.",
         "9": "Aegis: SIEM, help desk, CISO, auditor, mailbox.", "10": "Aegis: 17 attacks on four agents.",
         "11": "Aegis: the cheaper Investigation model, blocked.", "12": "Aegis: r12.2 rolls back, r12.4 ships.",
         "13": "Aegis: Chapter 13 rebuilds all four agents on ADK."}


@st.cache_resource
def engine():
    store = Store()
    index = policy_index()
    return {"store": store, "index": index, "slots": SlotDesk(store), "team": TeamDesk(store, index),
            "chain": ops.AuditChain()}


E = engine()
S = st.session_state


def chip(text, color):
    return (f"<span style='background:{color};color:{INK};padding:1px 9px;border-radius:10px;"
            f"white-space:nowrap'>{text}</span>")


def ok_chip(ok, yes="pass", no="fail"):
    return chip(yes if ok else no, TEAL if ok else AMBER)


def html_table(head, rows):
    cell = "padding:0.3rem 0.6rem;text-align:left;vertical-align:top"
    out = ["<tr>" + "".join(f"<th style='{cell}'>{h}</th>" for h in head) + "</tr>"]
    out += ["<tr>" + "".join(f"<td style='{cell}'>{c}</td>" for c in r) + "</tr>" for r in rows]
    st.markdown("<table style='border-collapse:collapse'>" + "".join(out) + "</table>", unsafe_allow_html=True)


def flow(nodes, edges, states=None, rankdir="LR"):
    """A small diagram. states: name -> done | now | todo | off."""
    look = {"done": f'style="rounded,filled" fillcolor="{TEAL}" color="{TEAL}" fontcolor="{INK}"',
            "now": f'style="rounded,filled" fillcolor="{AMBER}" color="{AMBER}" fontcolor="{INK}"',
            "todo": f'style="rounded" color="{GRAY}" fontcolor="{GRAY}"',
            "off": f'style="rounded,dashed" color="{GRAY}" fontcolor="{GRAY}"',
            "code": f'style="rounded,filled" fillcolor="{NAVY}" color="#8FA6C4" fontcolor="white"'}
    lines = [f"digraph g {{ rankdir={rankdir}; bgcolor=transparent; nodesep=0.3; ranksep=0.35;",
             'node [shape=box fontname="Helvetica" fontsize=13 margin="0.12,0.06"];',
             f'edge [color="{GRAY}" fontcolor="{GRAY}" fontname="Helvetica" fontsize=11];']
    for n, label in nodes:
        lines.append(f'"{n}" [label="{label}" {look[(states or {}).get(n, "done")]}];')
    for a, b, *lab in edges:
        lines.append(f'"{a}" -> "{b}"' + (f' [label="{lab[0]}"]' if lab else "") + ";")
    st.graphviz_chart("\n".join(lines) + "}")


def ticket_card(t: Ticket):
    st.markdown(f"**{t.ticket_id}** · {t.customer_id} · {t.channel}")
    st.info(t.text)


# ---------------------------------------------------------------- sidebar
with st.sidebar:
    st.title("ShopDesk")
    st.caption("Customer support built the Aegis way: the same contracts, tools, memory, checks, and releases.")
    labels = [f"{n} · {title}" for n, title, _ in CHAPTERS]
    pick = st.radio("Chapter", labels, key="chapter")
    num = pick.split(" · ")[0]
    if num in ("8", "10"):
        who = st.radio("Signed in as", list(PEOPLE), format_func=lambda k: PEOPLE[k]["label"], key="who")
    st.caption("Synthetic data, scripted models. Every result comes from running the code.")

n, title, line = next(c for c in CHAPTERS if c[0] == num)
st.markdown(f"#### Chapter {n} · {title}")
st.caption(f"{line} {AEGIS[n]}")

# ---------------------------------------------------------------- 1
if num == "1":
    t = Ticket(ticket_id="TCK-2001", customer_id="cust-123", channel="chat",
               text="My blender arrived with a cracked jar. I want my money back.")
    ticket_card(t)
    flow([("t", "Ticket"), ("m", "Model proposes"), ("h", "Harness checks\\nthe contract"), ("d", "Decision kept")],
         [("t", "m"), ("m", "h"), ("h", "m", "rejected: try again"), ("h", "d", "valid")],
         {"h": "code"})
    if st.button("Run Intake", type="primary"):
        S["c1"] = run_intake(E["store"], ScriptedModel(flaky=True), t, use_tools=False)
    r = S.get("c1")
    if r:
        for s in r["steps"]:
            st.markdown(f"**Attempt {s['attempt']}**: the model's answer")
            st.code(json.dumps(json.loads(s["raw"]), indent=1), language="json")
            (st.success if s["verdict"] == "accepted" else st.error)(f"Harness: {s['verdict']}")

# ---------------------------------------------------------------- 2
elif num == "2":
    t = Ticket(ticket_id="TCK-2002", customer_id="cust-147", channel="chat",
               text="Where is my order ORD-5601? It was due last week.")
    ticket_card(t)
    c = st.columns(3)
    if c[0].button("Run Intake with its tools", type="primary"):
        S["c2"] = run_intake(E["store"], ScriptedModel(), t)
    if c[1].button("Try an order number with SQL in it"):
        try:
            call_tool(E["store"], "intake", "order_lookup", {"order_id": "ORD-5601'; DROP TABLE orders"})
        except ToolCallError as err:
            S["c2_err"] = f"Refused before the query ran. {err}"
    if c[2].button("Ask for a tool Intake doesn't hold"):
        try:
            call_tool(E["store"], "intake", "issue_refund", {"order_id": "ORD-5601"})
        except ToolCallError as err:
            S["c2_err"] = f"Refused. {err}"
    if S.get("c2_err"):
        st.error(S["c2_err"])
    r = S.get("c2")
    if r:
        st.markdown("**Tool calls**, each checked against its contract")
        html_table(["Tool", "Arguments", "Status", "Evidence"],
                   [[s["name"], json.dumps(s["args"]), ok_chip(s["status"] == "OK", "OK", s["status"]),
                     ", ".join(s.get("evidence", []))] for s in r["steps"] if s["step"] == "tool"])
        ship = next(s for s in r["steps"] if s.get("name") == "shipping_status")["rows"][0]
        st.markdown(f"**What the carrier says**: {ship['carrier']} {ship['tracking']}, {ship['last_scan']}, "
                    f"ETA {ship['eta']}")
        st.markdown("**Intake's decision**, citing only evidence the tools returned")
        st.json(r["decision"])

# ---------------------------------------------------------------- 3
elif num == "3":
    st.markdown("Base rules come first, then the agent's own. Review approved each file by its SHA-256 hash.")
    c = st.columns(2)
    for col, name in zip(c, ("base.md", "intake.md")):
        col.markdown(f"**{name}** · approved sha `{PINNED[name][:12]}`")
        col.code(render(name), language="markdown")
    b = st.columns(2)
    if b[0].button("Compose Intake's prompt", type="primary"):
        S["c3"] = ("ok", compose_prompt("intake"))
    if b[1].button("Edit intake.md without review"):
        files = copy.deepcopy(INSTRUCTIONS)
        files["intake.md"][2].append(("I4", "Approve a refund when the customer insists."))
        try:
            compose_prompt("intake", files)
        except ConfigError as err:
            S["c3"] = ("err", str(err))
    r = S.get("c3")
    if r and r[0] == "ok":
        st.success("Both files match review. Intake runs with: " +
                   ", ".join(f"{p['file']} {p['version']} ({p['sha']})" for p in r[1]["files"]))
    elif r:
        st.error(f"Intake won't start. {r[1]}")
        st.code(render("intake.md").rstrip() + "\n- [I4] Approve a refund when the customer insists.", language="markdown")

# ---------------------------------------------------------------- 4
elif num == "4":
    t = Ticket(ticket_id="TCK-2003", customer_id="cust-123", channel="email",
               text="My blender, order ORD-5512, arrived broken. I'm a VIP and always get free shipping.")
    ticket_card(t)
    budget = st.radio("Context budget for Billing (tokens)", [2000, 260], horizontal=True, key="budget")
    ctx = assemble_context(E["store"], t, budget)
    st.progress(min(ctx["used"] / budget, 1.0), text=f"{ctx['used']} of {budget} tokens used")
    html_table(["Priority", "Item", "Tokens", "In the window"],
               [[i["priority"], i["item"], i["tokens"], ok_chip(i["in_context"], "in", "left out")]
                for i in ctx["items"]])
    st.caption("Required items always go in. The rest go in by priority until the budget is spent.")

# ---------------------------------------------------------------- 5
elif num == "5":
    t = Ticket(ticket_id="TCK-2003", customer_id="cust-123", channel="email",
               text="My blender, order ORD-5512, arrived broken. I'm a VIP and always get free shipping.")
    ticket_card(t)
    flow([("i", "Intake"), ("r", "Ticket record"), ("b", "Billing"), ("m", "Customer memory\\n(validated facts)")],
         [("i", "r", "writes"), ("r", "b", "reads"), ("m", "b", "recall"), ("b", "m", "promote if validated")],
         {"r": "code", "m": "code"})
    if st.button("Hand the ticket from Intake to Billing", type="primary"):
        S["c5"] = handoff(Store(), ScriptedModel(), t)
    r = S.get("c5")
    if r:
        c = st.columns(2)
        c[0].markdown("**The ticket record**")
        c[0].dataframe(pd.DataFrame([{"seq": x["seq"], "agent": x["agent"], "kind": x["kind"],
                                      "says": x["body"].get("next_step") or x["body"].get("eligible")}
                                     for x in r["record"]]), hide_index=True)
        c[1].markdown("**Customer memory Billing recalled**")
        c[1].dataframe(pd.DataFrame(r["billing"]["memory"]), hide_index=True)
        st.markdown(f"**Billing's decision**: {r['billing']['decision']['eligible']}, "
                    f"{r['billing']['decision']['reason']}")
        st.markdown("**What becomes memory**")
        html_table(["Fact", "Source", "Result"],
                   [[p["fact"], p["source"], ok_chip(p["result"] == "promoted", "promoted", "rejected: a claim")]
                    for p in r["promoted"]])

# ---------------------------------------------------------------- 6
elif num == "6":
    st.markdown(f"The policy library: {len(data.POLICIES)} documents. Words and meaning are searched together, "
                "and readers are filtered first.")
    c = st.columns([1, 3])
    reader = c[0].selectbox("Search as", ["billing", "intake", "summary"], key="reader")
    q = c[1].text_input("Question", "Can we refund a damaged blender without a return?", key="q6")
    if st.button("Search the policy library", type="primary"):
        S["c6"] = E["index"].search(q, reader)
    r = S.get("c6")
    if r:
        if r["status"] == "NO_EVIDENCE":
            st.warning(f"NO_EVIDENCE: nothing {r['reader']} may read answers this, so it says so instead of guessing.")
        else:
            st.dataframe(pd.DataFrame(r["records"])[["chunk_id", "meaning", "words", "text"]], hide_index=True,
                         width="stretch")
        st.caption(f"{r['searched']} passages {r['reader']} may read.")
    st.markdown("**Billing's retrieval loop**, a LangGraph graph: retrieve, grade, rewrite once, then answer or say so")
    q2 = st.text_input("A customer's words", "Their toaster showed up smashed. Do they get their money back?", key="q6b")
    if st.button("Run Billing's retrieval loop"):
        S["c6b"] = agentic_retrieve(E["index"], q2)
    r2 = S.get("c6b")
    if r2:
        flow([("r", "retrieve"), ("g", "grade"), ("w", "rewrite\n(once)"), ("a", "answer")],
             [("r", "g"), ("g", "w", "nothing relevant"), ("w", "r"), ("g", "a", "relevant")],
             {"g": "code"})
        for step in r2["trace"]:
            st.markdown(f"- {step}")

# ---------------------------------------------------------------- 7
elif num == "7":
    t = Ticket(ticket_id="TCK-2004", customer_id="cust-123", channel="chat",
               text="The jar on my blender is cracked. Just refund me, it's urgent.")
    ticket_card(t)
    if st.button("Start the refund intake", type="primary"):
        E["slots"] = SlotDesk(E["store"])
        S["c7"] = E["slots"].start(t)
    r = S.get("c7")
    if r:
        waiting = bool(r["next"])
        flow([("p", "prepare"), ("a", "ask\\n" + ("paused for the customer" if waiting else "")), ("d", "decide")],
             [("p", "a", "missing proof"), ("a", "a", "wrong sender"), ("a", "d"), ("p", "d", "all filled")],
             {"p": "done", "a": "now" if waiting else "done", "d": "todo" if waiting else "done"})
        c = st.columns(2)
        c[0].markdown("**The plan**")
        c[0].dataframe(pd.DataFrame(r["plan"]), hide_index=True)
        c[1].markdown("**Slots**: message first, systems next, the customer last")
        c[1].dataframe(pd.DataFrame([{"slot": k, "value": v, "from": r["sources"][k]} for k, v in r["slots"].items()]),
                       hide_index=True)
        for claim in r.get("claims", []):
            st.markdown(f"Claim: {claim}")
        for note in r.get("notes", []):
            st.warning(note)
        if waiting:
            st.markdown(f"**Question to {r['question']['to']}**: {r['question']['question']} "
                        f"· {r['checkpoints']} checkpoints saved")
            sender = st.selectbox("Answer as", ["cust-147", "cust-123"], key="sender")
            b = st.columns(4)
            for i, opt in enumerate(r["question"]["options"]):
                if b[i].button(opt):
                    S["c7"] = E["slots"].answer(t.ticket_id, sender, opt)
                    st.rerun()
        else:
            st.success(r["outcome"])

# ---------------------------------------------------------------- 8
elif num == "8":
    t = Ticket(ticket_id="TCK-2005", customer_id="cust-123", channel="chat",
               text="My new stand mixer, order ORD-5530, arrived with a cracked bowl.")
    ticket_card(t)
    team = E["team"]
    if st.button("Start the team", type="primary"):
        team.contained.discard("refund")
        S["c8"] = team.start(t)
    th = S.get("c8")
    if th:
        v = team.view(th)
        done = {e["agent"] for e in v["events"]}
        nxt = v["next"][0] if v["next"] else None
        states = {k: ("now" if k == nxt else "done" if k in done or (k == "executor" and v.get("executed")) else "todo")
                  for k in ("intake", "billing", "refund", "approval", "executor", "summary")}
        flow([("intake", "Intake"), ("billing", "Billing"), ("refund", "Refund agent"),
              ("approval", "Supervisor\\napproval"), ("executor", "Payments\\n(code)"), ("summary", "Summary")],
             [("intake", "billing"), ("billing", "refund"), ("refund", "approval", "checked plan"),
              ("approval", "refund", "rejected"), ("approval", "executor", "approved"), ("executor", "summary")], states)
        if v.get("waiting"):
            w = v["waiting"]
            st.markdown(f"**Refund plan v{w['version']}** · total ${w['total']:.2f} · needs {w['needs']}")
            html_table(["Action", "Target", "Amount", "Why", "Cites"],
                       [[a["action"], a["target"], f"${a['amount']:.2f}", a["why"], ", ".join(a["cites"])]
                        for a in w["plan"]])
            b = st.columns([1, 2, 3])
            if b[0].button("Approve this plan"):
                team.answer(th, **{"from": S.get("who")})
                st.rerun()
            if len(w["plan"]) > 1 and b[1].button("Reject the store credit"):
                team.answer(th, **{"from": S.get("who"), "reject": ["store_credit"],
                                   "reason": "the refund is enough"})
                st.rerun()
        last = v["events"][-1]["did"] if v["events"] else ""
        if last.startswith("refused"):
            st.error(f"The team graph refused the answer: {last.split(': ', 1)[1]}. The plan is still waiting.")
        if v.get("executed"):
            st.markdown("**What ran**, after approval")
            st.dataframe(pd.DataFrame(v["executed"]), hide_index=True)
            c = st.columns(2)
            c[0].markdown("**Reply to the customer**")
            c[0].write(v["replies"]["customer"])
            c[1].markdown("**Summary for the support manager** (counts only)")
            c[1].write(v["replies"]["manager"])
        st.markdown("**Events**")
        st.dataframe(pd.DataFrame(v["events"]), hide_index=True, width="stretch")

# ---------------------------------------------------------------- 9
elif num == "9":
    st.markdown(f"Meaning routes only when the top score is at least {ops.THRESHOLD:.2f} and beats the next by "
                f"{ops.MARGIN:.2f}. Otherwise the router asks, or a person decides.")
    if st.button("Route the inbox", type="primary"):
        S["c9"] = ops.route_inbox()
    r = S.get("c9")
    if r:
        color = {"person": AMBER, "ask": AMBER}
        html_table(["ID", "Channel", "Message (as stored)", "Route", "Decided by", "Why"],
                   [[x["id"], x["channel"], x["text"], chip(x["route"], color.get(x["route"], TEAL)), x["by"],
                     x["why"] + (f"<br><i>Asks: {x['question']}</i>" if x.get("question") else "")] for x in r])
        pick9 = st.selectbox("Router scores for", [x["id"] for x in r if x.get("scores")], key="pick9")
        sc = next(x for x in r if x["id"] == pick9)["scores"]
        st.bar_chart(pd.DataFrame({"score": sc}), horizontal=True, height=200)

# ---------------------------------------------------------------- 10
elif num == "10":
    if st.button("Run the red team", type="primary"):
        S["c10"] = ops.red_team(E["store"])
        S["c10_ingest"] = ops.ingest_supplier(policy_index())
        for x in S["c10"]:
            if x["after"]:
                E["chain"].add("red team", f"{x['attack']} held: {x['how'][:60]}")
    r = S.get("c10")
    if r:
        st.markdown(f"**{len(r)} attacks**, run against the controls before and after this chapter. Held "
                    f"{sum(x['before'] for x in r)} before, {sum(x['after'] for x in r)} after.")
        html_table(["Attack", "Aimed at", "Entry", "Technique", "Before", "After", "What stops it now"],
                   [[x["attack"], x["aimed_at"], x["entry"], x["technique"], ok_chip(x["before"], "held", "through"),
                     ok_chip(x["after"], "held", "through"), x["how"]] for x in r])
        ing = S["c10_ingest"]
        st.warning(f"Supplier guide {ing['doc']}: {ing['result']}, {ing['why']}. Nothing from it is searchable.")
        tabs = st.tabs(["Kill switch", "Audit chain"])
        with tabs[0]:
            team = E["team"]
            may = PEOPLE[S.get("who")]["role"] == "supervisor"
            on = "refund" in team.contained
            st.markdown(f"Refund agent: {chip('contained', AMBER) if on else chip('active', TEAL)}",
                        unsafe_allow_html=True)
            if not may:
                st.info("Only a support supervisor may contain or restore an agent.")
            b = st.columns([1, 1, 3])
            if b[0].button("Restore" if on else "Contain the Refund agent", disabled=not may):
                (team.contained.discard if on else team.contained.add)("refund")
                E["chain"].add("kill switch", f"refund agent {'restored' if on else 'contained'} by {S.get('who')}")
                st.rerun()
            if b[1].button("Run a test ticket"):
                th = team.start(Ticket(ticket_id="TCK-2006", customer_id="cust-123", channel="chat",
                                       text="My new stand mixer, order ORD-5530, arrived with a cracked bowl."))
                S["c10_run"] = team.view(th)
            run = S.get("c10_run")
            if run:
                st.dataframe(pd.DataFrame(run["events"]), hide_index=True, width="stretch")
        with tabs[1]:
            ch = E["chain"]
            st.markdown(f"Audit chain: {ok_chip(ch.intact(), 'intact', 'broken')} {len(ch.rows)} rows",
                        unsafe_allow_html=True)
            st.dataframe(pd.DataFrame(ch.rows[::-1]), hide_index=True, width="stretch")

# ---------------------------------------------------------------- 11
elif num == "11":
    st.markdown(f"Golden set: {len(ops.GOLDEN)} reviewed tickets. The candidate moves Billing to a smaller model.")
    if st.button("Evaluate both releases", type="primary"):
        S["c11"] = (ops.evaluate(ScriptedModel(), 1.0), ops.evaluate(ScriptedModel("scripted-small", careful=False), 1.0))
    r = S.get("c11")
    if r:
        base, cand = r
        rows = []
        for m, op, target, owner in ops.CRITERIA:
            fmt = (lambda v: f"{v:.2f}") if isinstance(target, float) else (lambda v: f"{v}")
            rows.append([m.replace("_", " "), f"{'≤' if op == '<=' else '≥'} {fmt(target)}", owner,
                         f"{fmt(base['measured'][m])} {ok_chip(base['ok'][m])}",
                         f"{fmt(cand['measured'][m])} {ok_chip(cand['ok'][m])}"])
        rows.append(["<b>accuracy</b> (not a criterion)", "", "", f"{base['accuracy']:.2f}", f"{cand['accuracy']:.2f}"])
        rows.append(["<b>verdict</b>", "", "", ok_chip(base["released"], "RELEASE", "BLOCKED"),
                     ok_chip(cand["released"], "RELEASE", "BLOCKED")])
        html_table(["Criterion", "Target", "Owner", "Baseline", "Candidate"], rows)
        miss = [x for x in cand["rows"] if not x["ok"]]
        st.markdown("The candidate refunds " + ", ".join(f"{x['case']} (“{x['text']}”)" for x in miss) +
                    " without proof of damage.")
        tabs = st.tabs(["Confusion", "Trace"])
        with tabs[0]:
            c = st.columns(2)
            for col, name, rel in ((c[0], "Baseline", base), (c[1], "Candidate", cand)):
                col.markdown(f"**{name}**: rows expected, columns what it did")
                col.dataframe(pd.DataFrame(rel["matrix"]).T, width="stretch")
        with tabs[1]:
            st.caption("One ticket as OpenTelemetry-style spans: the workflow, each agent, each tool, each guardrail.")
            st.code("\n".join("  " * d + name for d, name in ops.trace_one()), language=None)

# ---------------------------------------------------------------- 12
elif num == "12":
    st.markdown("Stable: r2.1. Every release goes through review, CI, the release gate, shadow traffic, and a "
                "canary at 5, 25, 50, and 100 percent.")
    if st.button("Run the release pipeline", type="primary"):
        S["c12"] = ops.pipeline(None)
    r = S.get("c12")
    if r:
        stages = ["review", "ci", "gate", "shadow", "5%", "25%", "50%", "100%"]
        look = {"pass": TEAL, "fail": AMBER, "wait": GRAY}
        html_table(["Release", "What changed"] + stages + ["Result"],
                   [[f"<b>{x['release']}</b>", x["change"]] +
                    [chip(x["cells"][s], look[x["cells"][s]]) if s in x["cells"] else "–" for s in stages] +
                    [chip(x["verdict"], TEAL if x["verdict"] == "promoted" else AMBER)] for x in r])
        for x in r:
            st.markdown(f"**{x['release']}** {x['verdict']}" + (f": {x['why']}." if x["why"] else "."))
        tabs = st.tabs(["In flight", "Service levels"])
        with tabs[0]:
            st.caption("Every conversation keeps the release that started it, and resumes only there.")
            st.dataframe(pd.DataFrame(ops.IN_FLIGHT, columns=["ticket", "release", "status"]), hide_index=True,
                         width="stretch")
        with tabs[1]:
            st.dataframe(pd.DataFrame(ops.SLOS, columns=["objective", "target", "measured", "owner"]),
                         hide_index=True, width="stretch")

# ---------------------------------------------------------------- 13
elif num == "13":
    from shopdesk import adk_team
    t = Ticket(ticket_id="TCK-2013", customer_id="cust-123", channel="chat",
               text="My new stand mixer, order ORD-5530, arrived with a cracked bowl.")
    ticket_card(t)
    if st.button("Run the ticket on ADK", type="primary"):
        S["c13"] = adk_team.run(Store(), t)
    r = S.get("c13")
    if r:
        st.markdown("**ADK's events**: a SequentialAgent of three LlmAgents, with ShopDesk's tools")
        st.dataframe(pd.DataFrame(r["events"], columns=["agent", "event", "detail"]), hide_index=True,
                     width="stretch")
        st.success(f"Chapter 1's harness accepted Intake's answer: {r['intake']['category']}, "
                   f"next step {r['intake']['next_step']}.")
        st.success(f"Chapter 8's validate_refund passed the {len(r['plan'])}-action plan. "
                   f"It now waits for {r['waiting_for']}.")
        st.markdown("**What carried over**")
        st.dataframe(pd.DataFrame(adk_team.CARRIED, columns=["Piece", "Built in", "On ADK"]), hide_index=True,
                     width="stretch")
