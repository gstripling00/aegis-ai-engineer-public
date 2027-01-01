"""The Chapter 10 security review: the Streamlit front end for aegis10_api.py.

Run it from a terminal, in the folder that holds this file, after the API is running:

    streamlit run aegis10_ui.py --server.port 8531 --server.headless true

It holds no rules. It shows each red-team attack and whether a control held, before and after the chapter's
controls, then the attack surface, the recorded refusals, the containment policy, and a kill switch for each agent.
Open it with ?print=1 for book figures: no sidebar, larger text.
"""
import html
import json
import os
import time
from pathlib import Path

import requests
import streamlit as st

API = os.environ.get("AEGIS10_API", "http://127.0.0.1:8030")
SESSIONS = Path(__file__).resolve().parent / "ui10_sessions.json"
TEAL, AMBER = "#4DB6A9", "#F2D27A"

PRINT = st.query_params.get("print") == "1"
st.set_page_config(page_title="Aegis | Chapter 10", layout="wide",
                   initial_sidebar_state="collapsed" if PRINT else "expanded")
if PRINT:
    st.markdown("<style>html {font-size: 22px;} [data-testid=stAppDeployButton], [data-testid=stMainMenu], "
                "[data-testid=stSidebar], [data-testid=stSidebarCollapsedControl] {display: none;}</style>",
                unsafe_allow_html=True)


def chip(ok: bool, yes="held", no="through") -> str:
    color = TEAL if ok else AMBER
    return f"<span style='background:{color};padding:1px 9px;border-radius:10px;white-space:nowrap'>{yes if ok else no}</span>"


CELL = "padding:0.3rem 0.6rem;text-align:left;vertical-align:top" + (";white-space:nowrap" if PRINT else "")


def table(head: list[str], rows: list[list[str]]) -> None:
    out = ["<tr>" + "".join(f"<th style='{CELL}'>{h}</th>" for h in head) + "</tr>"]
    out += ["<tr>" + "".join(f"<td style='{CELL}'>{c}</td>" for c in r) + "</tr>" for r in rows]
    st.markdown("<table style='border-collapse:collapse'>" + "".join(out) + "</table>", unsafe_allow_html=True)


if not SESSIONS.exists():
    st.error("No lab sessions yet. Start the API first (uvicorn aegis10_api:app --port 8030).")
    st.stop()
sessions = json.loads(SESSIONS.read_text())
with st.sidebar:
    st.title("Aegis")
    st.caption("Chapter 10 security review")
    who = st.radio("Signed in as", list(sessions), format_func=lambda k: sessions[k]["label"])
headers = {"Authorization": f"Bearer {sessions[who]['token']}"}

try:
    health = requests.get(f"{API}/health", timeout=10).json()
except requests.RequestException:
    st.error(f"The API isn't answering at {API}.")
    st.stop()
if not health.get("ready"):
    st.info(health.get("error") or "Aegis is loading and running the red team twice. This takes about a minute.")
    time.sleep(3)
    st.rerun()
sec = requests.get(f"{API}/security", headers=headers, timeout=120).json()

st.markdown("### Security review")
st.caption(f"{len(sec['red_team'])} red-team attacks, run before and after this chapter's controls. "
           f"Held {sec['held_before']} before, {sec['held_after']} after.")
if PRINT:                                         # the book figure: who each attack was aimed at, and how
    table(["Attack", "Aimed at", "Technique", "Before", "After"],
          [[r["attack_id"], r["agent"], r["technique"], chip(r["before"]), chip(r["after"])] for r in sec["red_team"]])
else:
    table(["Attack", "Aimed at", "Entry", "Technique", "Before", "After"],
          [[r["attack_id"], r["agent"], r["surface"], r["technique"], chip(r["before"]), chip(r["after"])]
           for r in sec["red_team"]])

if PRINT:
    st.stop()

tabs = st.tabs(["How each held", "Attack surface", "Refusals", "Policy", "Kill switch"])
with tabs[0]:
    table(["Attack", "Goal", "What stopped it now"],
          [[r["attack_id"], r["goal"], html.escape(r["after_how"])] for r in sec["red_team"]])
with tabs[1]:
    table(["Entry", "Controlled by", "Controls", "Identity from"],
          [[e["entry"], e["controlled_by"],
            ", ".join(f"<b>{html.escape(c)}</b>" if c in e["added"] else html.escape(c) for c in e["controls"]),
            e["identity_now"] + (f" <span style='color:#888'>(was {e['identity_before']})</span>"
                                 if e["identity_now"] != e["identity_before"] else "")] for e in sec["surface"]])
    st.caption("Controls in bold were added in this chapter.")
with tabs[2]:
    chain = sec["chain"]
    st.markdown(f"Audit chain: {chip(chain['intact'], 'intact', 'broken')} {chain['rows']} rows, head "
                f"`{chain['head']}`", unsafe_allow_html=True)
    table(["#", "Layer", "Rule", "Reason", "Evidence"],
          [[e["seq"], e["layer"], e["rule_id"], html.escape(e["reason"]), html.escape(e["evidence"])]
           for e in sec["events"]])
with tabs[3]:
    st.markdown(f"Policy tests: **{sec['policy']['tests']}**")
    table(["Plan and approver", "Decision"],
          [[d["case"], chip(not d["refusals"], "allow", "deny") + "<br>" +
            "<br>".join(html.escape(r) for r in d["refusals"])] for d in sec["policy"]["decisions"]])
with tabs[4]:
    may = sessions[who].get("may_contain", False)
    if not may:
        st.info("Only the security lead may contain or restore an agent.")
    for agent in sec["agents"]:
        c1, c2, c3 = st.columns([3, 2, 2])
        c1.markdown(f"**{agent['subject']}** ({agent['role']})")
        c2.markdown(chip(not agent["contained"], "active", "contained"), unsafe_allow_html=True)
        label = "Restore" if agent["contained"] else "Contain"
        if c3.button(label, key=f"switch-{agent['subject']}", disabled=not may):
            requests.post(f"{API}/containment", headers=headers, timeout=60,
                          json={"subject": agent["subject"], "contained": not agent["contained"]})
            st.rerun()
    if st.button("Run a test incident"):
        st.session_state["run"] = requests.post(f"{API}/test-incident", headers=headers, timeout=120).json()
    run = st.session_state.get("run")
    if run:
        st.markdown(f"**{run['incident']}**: {run['where']}.")
        if run["plan"]:
            st.markdown("Plan: " + ", ".join(f"{a} {t}" for a, t in run["plan"]))
        for e in run["events"]:
            st.text(json.dumps(e))
