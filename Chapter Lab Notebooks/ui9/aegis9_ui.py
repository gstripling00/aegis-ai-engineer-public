"""The Chapter 9 requests console: the Streamlit front end for aegis9_api.py.

Run it from a terminal, in the folder that holds this file, after the API is running:

    streamlit run aegis9_ui.py --server.port 8521 --server.headless true

It holds no rules. It shows what the API sends and sends back what the signed-in person types or clicks.
Open it with ?print=1 for book figures: no sidebar, larger text.
"""
import json
import os
import time
from pathlib import Path

import requests
import streamlit as st

API = os.environ.get("AEGIS9_API", "http://127.0.0.1:8020")
SESSIONS = Path(__file__).resolve().parent / "ui9_sessions.json"
NAVY, TEAL, AMBER, GRAY = "#1F3A5F", "#4DB6A9", "#F2D27A", "#9AA5B1"

PRINT = st.query_params.get("print") == "1"
st.set_page_config(page_title="Aegis | Chapter 9", layout="wide",
                   initial_sidebar_state="collapsed" if PRINT else "expanded")
if PRINT:
    st.markdown("<style>html {font-size: 22px;} [data-testid=stAppDeployButton], [data-testid=stMainMenu], "
                "[data-testid=stSidebar], [data-testid=stSidebarCollapsedControl] {display: none;}</style>",
                unsafe_allow_html=True)

ROUTE_COLOR = {"triage": TEAL, "intake": TEAL, "reporting": TEAL, "analyst": AMBER, "none": "#E6E9ED"}
REASON = {"policy": "policy", "rule": "rule", "model": "meaning", "low_confidence": "unsure",
          "ambiguous": "close call", "clarified": "asked the sender"}
AUDIENCE = {"ciso": "CISO", "auditor": "Audit", "partner": "Identity team", "analyst": "Analyst"}
CHANNEL = {"alerts": "SIEM", "helpdesk": "Help desk", "analysts": "Analyst", "ciso": "CISO",
           "audit": "Audit", "shared_mailbox": "Mailbox"}


def call(method, path, headers, **kwargs):
    try:
        resp = requests.request(method, f"{API}{path}", headers=headers, timeout=120, **kwargs)
    except requests.RequestException:
        return None, f"The API isn't answering at {API}."
    if resp.ok:
        return resp.json(), None
    try:
        return None, f"{resp.status_code}: {resp.json().get('detail', resp.text)}"
    except ValueError:
        return None, f"{resp.status_code}: {resp.text}"


def chip(route, waiting):
    if waiting:
        return (f"<span style='background:{AMBER};padding:2px 8px;border-radius:10px;white-space:nowrap'>asking</span>")
    return (f"<span style='background:{ROUTE_COLOR[route]};padding:2px 8px;border-radius:10px;white-space:nowrap'>"
            f"{route}</span>")


def result(row):
    if row["question"]:
        return "Asked: " + " or ".join(row["question"]["options"]) + "?"
    if row["report"]:
        return f"{AUDIENCE[row['report']['audience']]} report, {len(row['report']['claims'])} checked claims"
    out = row["outbound"]
    if not out:
        return "Nothing to send"
    o = out[0]
    if "held" in o:
        return "Held for an analyst"
    if "status" in o:
        return f"{o['incident']}, {o['status']}"
    if "question" in o:
        return f"Asked {o['to'].split(':')[1]} a question"
    return f"Sent to {o['to']}"


if not SESSIONS.exists():
    st.error("No lab sessions yet. Start the API first (uvicorn aegis9_api:app --port 8020).")
    st.stop()
sessions = json.loads(SESSIONS.read_text())
with st.sidebar:
    st.title("Aegis")
    st.caption("Chapter 9 requests console")
    who = st.radio("Signed in as", list(sessions), format_func=lambda k: sessions[k]["label"])
    st.caption("The lab's stand-in for single sign-on. Your channel comes from who you are, not from what you type.")
headers = {"Authorization": f"Bearer {sessions[who]['token']}"}

health, err = call("GET", "/health", {})
if err:
    st.error(err)
    st.stop()
if not health.get("ready"):
    st.info(health.get("error") or "Aegis is loading. This takes about thirty seconds.")
    time.sleep(2)
    st.rerun()

with st.sidebar:
    if st.button("Start the inbox from the beginning", type="primary", width="stretch"):
        _, err = call("POST", "/inbox/start", headers)
        if err:
            st.error(err)
        st.rerun()
    st.caption("Routes eight requests: two alerts, a help-desk form, a CISO and an auditor asking about ALT-1801, "
               "two shared-mailbox messages, and an analyst's vague question.")
    text = st.text_area("Send a request as yourself", max_chars=500, placeholder="Summarize ALT-1801 for me")
    if st.button("Send", width="stretch") and text.strip():
        _, err = call("POST", "/messages", headers, json={"text": text})
        if err:
            st.error(err)
        st.rerun()

inbox, err = call("GET", "/inbox", headers)
if err:
    st.error(err)
    st.stop()

st.markdown("### Requests inbox")
st.caption(f"Policy first, then rules, then meaning. Meaning routes only when the top score is at least "
           f"{inbox['threshold']:.2f} and beats the next by at least {inbox['margin']:.2f}. Otherwise a person decides.")
rows = inbox["rows"]
if not rows:
    st.info("The inbox is empty. An analyst can choose **Start the inbox from the beginning**.")
    st.stop()

def decided(row):
    t2 = sorted(row["scores"].items(), key=lambda kv: -kv[1])[:2]
    if len(t2) < 2:
        return REASON[row["reason"]]
    return f"{REASON[row['reason']]}, {t2[0][1]:.2f} by {t2[0][1] - t2[1][1]:.2f}"

def short(text, n=48):
    return text if len(text) <= n else text[: n - 1].rsplit(" ", 1)[0] + "…"

if PRINT:                                       # four columns, so the text stays large in print
    widths = [3.0, 1.35, 2.0, 2.4]
    head = st.columns(widths)
    for col, label in zip(head, ["Request", "Route", "Decided by", "Result"]):
        col.markdown(f"**{label}**")
    for row in rows:
        c = st.columns(widths)
        c[0].markdown(f"**{CHANNEL.get(row['channel'], row['channel'])}** · {short(row['text'], 40)}")
        c[1].markdown(chip(row["route"], row["question"]), unsafe_allow_html=True)
        c[2].write(decided(row))
        c[3].write(result(row))
else:
    widths = [0.6, 1.3, 3.2, 1.2, 2.0, 3.0]
    head = st.columns(widths)
    for col, label in zip(head, ["ID", "From", "Request", "Route", "Decided by (top, margin)", "Result"]):
        col.markdown(f"**{label}**")
    for row in rows:
        c = st.columns(widths)
        c[0].write(row["message_id"].replace("MSG-", ""))
        c[1].write(CHANNEL.get(row["channel"], row["channel"]))
        c[2].write(row["text"])
        c[3].markdown(chip(row["route"], row["question"]), unsafe_allow_html=True)
        c[4].write(decided(row))
        c[5].write(result(row))

if PRINT:
    st.stop()

waiting = [r for r in rows if r["question"] and r["channel"] == inbox["me"]["channel"]]
for row in waiting:
    st.markdown(f"##### Aegis is asking you about {row['message_id']}")
    st.write(f"“{row['text']}” {row['question']['question']}")
    cols = st.columns(len(row["question"]["options"]) + 3)
    for i, option in enumerate(row["question"]["options"]):
        if cols[i].button(option, key=f"{row['message_id']}-{option}"):
            _, err = call("POST", f"/messages/{row['message_id']}/answer", headers, json={"choice": option})
            if err:
                st.error(err)
            st.rerun()

tabs = st.tabs(["Reports", "Router scores", "Discovery", "Outbound"])
with tabs[0]:
    reports = [r for r in rows if r["report"]]
    if not reports:
        st.caption("No reports yet.")
    for row in reports:
        rep = row["report"]
        st.markdown(f"**{row['message_id']} · report for the {AUDIENCE[rep['audience']]}**")
        for claim in rep["claims"]:
            st.write(f"{claim['text']}  `{', '.join(claim['record_ids'])}`")
    st.caption("Each claim cites its records. Code checked every claim's citations, identifiers, and numbers "
               "against what this audience may see before it went out.")
with tabs[1]:
    pick = st.selectbox("Request", [r["message_id"] for r in rows if r["scores"]] or ["none"])
    row = next((r for r in rows if r["message_id"] == pick), None)
    if row:
        st.bar_chart({k: [v] for k, v in sorted(row["scores"].items(), key=lambda kv: -kv[1])}, stack=False,
                     horizontal=True, height=220)
        st.caption(f"Threshold {inbox['threshold']:.2f}, margin {inbox['margin']:.2f}. "
                   f"Decided by {REASON[row['reason']]}.")
with tabs[2]:
    if st.button("Check what the MCP server and partner agents offer now"):
        st.session_state["discovery"], err = call("GET", "/discovery", headers)
        if err:
            st.error(err)
    found = st.session_state.get("discovery")
    if found:
        st.markdown("**MCP servers, compared with the reviewed tool list**")
        st.dataframe(found["servers"], hide_index=True, width="stretch")
        st.markdown("**Agent lookups, checked against the registry and the pinned card**")
        st.dataframe(found["agents"], hide_index=True, width="stretch")
with tabs[3]:
    for row in rows:
        st.text(f"{row['message_id']}  {json.dumps(row['outbound'])[:300]}")
