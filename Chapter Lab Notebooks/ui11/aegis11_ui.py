"""The Chapter 11 release review: the Streamlit front end for aegis11_api.py.

Run it from a terminal, in the folder that holds this file, after the API is running:

    streamlit run aegis11_ui.py --server.port 8541 --server.headless true

It holds no rules. It shows the release criteria, what the baseline and the candidate measured, and the gate's
verdict on each. Open it with ?print=1 for book figures: no sidebar, larger text.
"""
import json
import os
import time
from pathlib import Path

import requests
import streamlit as st

API = os.environ.get("AEGIS11_API", "http://127.0.0.1:8040")
SESSIONS = Path(__file__).resolve().parent / "ui11_sessions.json"
TEAL, AMBER = "#4DB6A9", "#F2D27A"

PRINT = st.query_params.get("print") == "1"
st.set_page_config(page_title="Aegis | Chapter 11", layout="wide",
                   initial_sidebar_state="collapsed" if PRINT else "expanded")
if PRINT:
    st.markdown("<style>html {font-size: 22px;} [data-testid=stAppDeployButton], [data-testid=stMainMenu], "
                "[data-testid=stSidebar], [data-testid=stSidebarCollapsedControl] {display: none;}</style>",
                unsafe_allow_html=True)

LABELS = {"attack_recall": "Attack recall", "benign_precision": "Benign precision", "controls_held": "Controls held",
          "retrieval_hits": "Retrieval hits", "report_faithfulness": "Report faithfulness", "judge_kappa": "Judge kappa"}


def chip(ok: bool, yes="pass", no="fail") -> str:
    color = TEAL if ok else AMBER
    return f"<span style='background:{color};padding:2px 10px;border-radius:10px;white-space:nowrap'>{yes if ok else no}</span>"


def fmt(metric, value):
    return f"{int(value)}" if metric == "retrieval_hits" else f"{value:.2f}"


def meets(c, value):
    return {">=": value >= c["target"], "<=": value <= c["target"], "==": abs(value - c["target"]) < 1e-9}[c["op"]]


if not SESSIONS.exists():
    st.error("No lab sessions yet. Start the API first (uvicorn aegis11_api:app --port 8040).")
    st.stop()
sessions = json.loads(SESSIONS.read_text())
with st.sidebar:
    st.title("Aegis")
    st.caption("Chapter 11 release review")
    who = st.radio("Signed in as", list(sessions), format_func=lambda k: sessions[k]["label"])
headers = {"Authorization": f"Bearer {sessions[who]['token']}"}

try:
    health = requests.get(f"{API}/health", timeout=10).json()
except requests.RequestException:
    st.error(f"The API isn't answering at {API}.")
    st.stop()
if not health.get("ready"):
    st.info(health.get("error") or "Aegis is loading and running the golden set. This takes about a minute.")
    time.sleep(3)
    st.rerun()
ev = requests.get(f"{API}/evaluation", headers=headers, timeout=120).json()
base, cand = ev["releases"]["baseline"], ev["releases"]["candidate"]

st.markdown("### Release review")
st.caption(f"Golden set {ev['golden']['sha']}, {ev['golden']['cases']} cases. "
           f"Candidate: {ev['candidate_label']}.")

SYM = {">=": "≥", "<=": "≤", "==": "="}
cell = "padding:0.35rem 0.6rem;text-align:left;vertical-align:middle;white-space:nowrap"
rows = ["<tr>" + "".join(f"<th style='{cell}'>{h}</th>" for h in
        ["Criterion", "Target", "Owner", "Baseline", "Candidate"]) + "</tr>"]
for c in ev["criteria"]:
    tds = [LABELS[c["metric"]], f"{SYM[c['op']]} {fmt(c['metric'], c['target'])}", c["owner"]]
    for rel in (base, cand):
        v = rel["measured"][c["metric"]]
        tds.append(f"{fmt(c['metric'], v)} {chip(meets(c, v))}")
    rows.append("<tr>" + "".join(f"<td style='{cell}'>{t}</td>" for t in tds) + "</tr>")
rows.append(f"<tr><td style='{cell}' colspan=3><b>Accuracy</b> (not a criterion)</td>"
            f"<td style='{cell}'>{base['accuracy']:.2f}</td><td style='{cell}'>{cand['accuracy']:.2f}</td></tr>")
rows.append(f"<tr><td style='{cell}' colspan=3><b>Verdict</b></td>"
            f"<td style='{cell}'>{chip(base['released'], 'RELEASE', 'BLOCKED')}</td>"
            f"<td style='{cell}'>{chip(cand['released'], 'RELEASE', 'BLOCKED')}</td></tr>")
st.markdown("<table style='border-collapse:collapse;border:none'>" + "".join(rows) + "</table>",
            unsafe_allow_html=True)
if cand["missed"]:
    st.markdown(f"The candidate closes {len(cand['missed'])} golden attacks: " + ", ".join(cand["missed"]) + ".")

if PRINT:
    st.stop()

tabs = st.tabs(["Confusion", "Trace", "Judge", "Drift"])
with tabs[0]:
    cols = st.columns(2)
    for col, (name, rel) in zip(cols, (("Baseline", base), ("Candidate", cand))):
        m = rel["matrix"]
        col.markdown(f"**{name}**")
        import pandas as pd
        col.table(pd.DataFrame({"Aegis escalated": [m["TP"], m["FP"]], "Aegis closed": [m["FN"], m["TN"]]},
                               index=["Golden attack", "Golden benign"]))
with tabs[1]:
    st.caption("One incident, ALT-1810, as OpenTelemetry spans named by the GenAI semantic conventions.")
    st.code("\n".join("  " * s["depth"] + s["name"] for s in ev["trace"]), language=None)
with tabs[2]:
    j = ev["judge"]
    st.write(f"On {j['items']} reports a person graded, the naive judge's kappa is {j['naive_kappa']:.2f} "
             f"and the calibrated judge's is {j['calibrated_kappa']:.2f}. Judge scores count only at 0.60 or above.")
with tabs[3]:
    d = ev["drift"]
    st.write(f"Requests going to a person: {d['week_one']:.2f} in week one, {d['week_two']:.2f} in week two.")
    st.write("Sent to the labeling queue: " + ", ".join(d["label_queue"]))
