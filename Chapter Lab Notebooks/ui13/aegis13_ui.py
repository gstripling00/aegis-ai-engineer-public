"""The Chapter 13 console: Aegis on Google's Agent Development Kit.

Run it from a terminal, in the folder that holds this file, while the Chapter 13 lab's kernel is running:

    streamlit run aegis13_ui.py --server.port 8552 --server.headless true

It holds no rules and no model. It reads overview.json, which the lab writes in Step 13.16a, and it talks to ADK's
own API server, which the lab started in Step 13.15, the same way any production front end would.
Open it with ?print=1 for book figures: no sidebar, larger text.
"""
import json
import os
from pathlib import Path

import graphviz
import pandas as pd
import requests
import streamlit as st

API = os.environ.get("AEGIS13_API", "http://127.0.0.1:8013")
OVERVIEW = Path(__file__).resolve().parent / "overview.json"
NAVY, TEAL, AMBER, GRAY = "#1F3A5F", "#4DB6A9", "#F2D27A", "#E6E9EE"

PRINT = st.query_params.get("print") == "1"
st.set_page_config(page_title="Aegis | Chapter 13", layout="wide",
                   initial_sidebar_state="collapsed" if PRINT else "expanded")
if PRINT:
    st.markdown("<style>html {font-size: 22px;} [data-testid=stAppDeployButton], [data-testid=stMainMenu], "
                "[data-testid=stSidebar], [data-testid=stSidebarCollapsedControl], header {display: none;} "
                "[data-testid=stMainBlockContainer] {max-width: 980px; padding-top: 0.4rem;}</style>",
                unsafe_allow_html=True)

if not OVERVIEW.exists():
    st.error("No overview yet. Run Step 13.16a in the Chapter 13 lab first.")
    st.stop()
ov = json.loads(OVERVIEW.read_text())

# Who owns each node, and which chapter's code it runs. The graph is ADK's; the checks are yours.
OWNER = {"triage": "agent", "investigation": "agent", "remediation": "agent", "reporting": "agent",
         "approval": "person", "open_incident": "code", "scope": "code", "execute": "code",
         "done": "code", "to_a_person": "person"}
FILL = {"agent": TEAL, "code": "white", "person": AMBER}
CHAPTER = {"open_incident": "Ch 2 contract", "triage": "Ch 3 to 7 checks", "investigation": "Ch 7 plan",
           "scope": "Ch 8 blast radius", "remediation": "Ch 8 R16", "approval": "Ch 10 signed token",
           "execute": "Ch 8 MCP and A2A", "reporting": "Ch 8 disclosure check", "to_a_person": "", "done": ""}


def graph() -> graphviz.Digraph:
    g = graphviz.Digraph(graph_attr={"rankdir": "TB" if PRINT else "LR", "bgcolor": "transparent", "nodesep": "0.25",
                                     "ranksep": "0.35", "fontname": "Helvetica"},
                         node_attr={"shape": "box", "style": "rounded,filled", "fontname": "Helvetica",
                                    "fontsize": "16" if PRINT else "13", "color": NAVY, "fontcolor": NAVY, "penwidth": "1.4"},
                         edge_attr={"color": NAVY, "fontname": "Helvetica", "fontsize": "14" if PRINT else "10", "fontcolor": NAVY,
                                    "arrowsize": "0.7"})
    for name in ov["nodes"]:
        if name == "__START__":
            continue
        label = name.replace("_", " ")
        if CHAPTER.get(name):
            label += f"\n{CHAPTER[name]}"
        g.node(name, label, fillcolor=FILL[OWNER.get(name, "code")])
    seen = set()
    for src, dst, route in ov["edges"]:
        if src == "__START__" or (src, dst) in seen:
            continue
        seen.add((src, dst))
        g.edge(src, dst, label="" if route in (None, "") else route.lower().replace("_", " "))
    return g


st.markdown("### Aegis on ADK")
(st.markdown if PRINT else st.caption)(
    f"Release {ov['release']['id']} ({ov['release']['digest']}), google-adk {ov['adk']}. "
    f"Teal nodes call a Gemma model through ADK, white nodes are your code, amber nodes wait for a person.")
st.graphviz_chart(graph(), use_container_width=True)

if PRINT:
    st.stop()

tabs = st.tabs(["New incident", "ALT-1801", "Release", "Trace", "What carried over"])

with tabs[0]:
    st.caption("Runs through ADK's API server at " + API + ". Approving asks the lab's identity provider for a "
               "token bound to this plan, like the analyst's sign-in in Chapter 10.")
    choice = st.selectbox("Alert", [a["alert_id"] for a in ov["alerts"]])
    alert = next(a for a in ov["alerts"] if a["alert_id"] == choice)
    st.json(alert, expanded=False)
    sid = st.session_state.get("sid")
    if st.button("Start this incident"):
        sid = f"{choice}-ui-{os.urandom(2).hex()}"
        body = {**alert, "alert_id": sid}
        requests.post(f"{API}/apps/aegis/users/soc/sessions", json={"session_id": sid}, timeout=30)
        with st.spinner("Aegis is working. With a live model this takes a minute or two."):
            events = requests.post(f"{API}/run", json={"app_name": "aegis", "user_id": "soc", "session_id": sid,
                                                       "new_message": {"role": "user", "parts": [
                                                           {"text": json.dumps(body)}]}}, timeout=900).json()
        st.session_state.update(sid=sid, events=events)
    if sid:
        session = requests.get(f"{API}/apps/aegis/users/soc/sessions/{sid}", timeout=30).json()
        state = session.get("state", {})
        st.dataframe(pd.DataFrame(state.get("events", [])), hide_index=True)
        events = st.session_state.get("events", [])
        ask = next((p["functionCall"] for e in events for p in (e.get("content") or {}).get("parts", [])
                    if p.get("functionCall", {}).get("name") == "adk_request_input"), None)
        if ask and not state.get("reports"):
            plan = ask["args"]["payload"]["plan"]
            st.markdown("**Remediation proposes:**")
            keep = []
            for a in plan["actions"]:
                if st.checkbox(f"{a['action']} {a['target']}", value=True, key=f"{sid}-{a['action']}-{a['target']}"):
                    keep.append((a["action"], a["target"]))
            if st.button("Approve as analyst07"):
                reject = [[a["action"], a["target"]] for a in plan["actions"] if (a["action"], a["target"]) not in keep]
                token = requests.post(f"{API}/lab/sign-in", json={"subject": "analyst07", "plan": plan}, timeout=30).json()["token"]
                reply = {"token": token, **({"reject": reject} if reject else {})}
                with st.spinner("Aegis is acting on the approval."):
                    events = requests.post(f"{API}/run", json={
                        "app_name": "aegis", "user_id": "soc", "session_id": sid,
                        "invocation_id": next(e["invocationId"] for e in events),
                        "new_message": {"role": "user", "parts": [{"functionResponse": {
                            "id": ask["id"], "name": ask["name"], "response": reply}}]}}, timeout=900).json()
                st.session_state["events"] = events
                st.rerun()
        for r in state.get("reports", []):
            st.markdown(f"**{r['audience']}**")
            for c in r.get("claims", [r.get("held", "")]):
                st.markdown(f"- {c}")

with tabs[1]:
    run = ov["alt_1801"]
    st.dataframe(pd.DataFrame(run["events"]), hide_index=True)
    if run["executions"]:
        st.dataframe(pd.DataFrame(run["executions"]), hide_index=True)
    for r in run["reports"]:
        st.markdown(f"**{r['audience']}**")
        for c in r.get("claims", [r.get("held", "")]):
            st.markdown(f"- {c}")

with tabs[2]:
    g = ov["gate"]
    st.markdown(f"**Gate on the golden set:** {g['verdict']}. Attack recall {g['attack_recall']:.2f}, "
                f"benign precision {g['benign_precision']:.2f}.")
    st.write(g["matrix"])
    for f in g["failures"]:
        st.markdown(f"- {f}")
    b = g["behavior"]
    st.markdown(f"Per incident: median {b['median_seconds']:.0f}s, {b['model_calls']:.1f} model calls, "
                f"{b['tokens']:.0f} tokens. Repairs {b['repairs']}, handed to a person {b['to_a_person']} "
                f"of {b['incidents']}.")
    r = ov["release"]
    st.markdown(f"**{r['id']}** changes {', '.join(r['kinds'])}. Approvers: {', '.join(r['approvers'])}. "
                f"Stages: {', '.join(r['stages'])}.")
    st.markdown(f"Shadow against r12.4: {r['shadow_agree']} of {r['shadow_total']} agree.")
    for name, ok in ov["deploy_checks"]:
        st.markdown(f"{'✓' if ok else '✗'} {name}")

with tabs[3]:
    t = ov["trace"]
    st.markdown(f"ALT-1832: one trace, {t['spans']} spans, across {t['invocations']} invocations.")
    st.bar_chart(pd.Series(t["operations"]).sort_values(ascending=False))
    st.markdown("Agents in the trace: " + ", ".join(t["agents"]))

with tabs[4]:
    st.dataframe(pd.DataFrame(ov["carried_over"], columns=["Piece", "From", "In ADK"]), hide_index=True)
