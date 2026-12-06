"""The Chapter 12 release pipeline: the Streamlit front end for aegis12_api.py.

Run it from a terminal, in the folder that holds this file, after the API is running:

    streamlit run aegis12_ui.py --server.port 8551 --server.headless true

It holds no rules. It shows each candidate release's path through review, CI, the gate, a shadow run, and the
canary steps, then the runs in flight, the error budgets, what each routing policy costs, and the deploy checks.
Open it with ?print=1 for book figures: no sidebar, larger text.
"""
import json
import os
import time
from pathlib import Path

import pandas as pd
import requests
import streamlit as st

API = os.environ.get("AEGIS12_API", "http://127.0.0.1:8050")
SESSIONS = Path(__file__).resolve().parent / "ui12_sessions.json"
TEAL, AMBER, GRAY = "#4DB6A9", "#F2D27A", "#E6E9EE"

PRINT = st.query_params.get("print") == "1"
st.set_page_config(page_title="Aegis | Chapter 12", layout="wide",
                   initial_sidebar_state="collapsed" if PRINT else "expanded")
if PRINT:
    st.markdown("<style>html {font-size: 22px;} [data-testid=stAppDeployButton], [data-testid=stMainMenu], "
                "[data-testid=stSidebar], [data-testid=stSidebarCollapsedControl] {display: none;} "
                "[data-testid=stMainBlockContainer] {max-width: 960px;}</style>",
                unsafe_allow_html=True)

COLUMNS = [("approvals", "Review"), ("ci", "CI"), ("gate", "Gate"), ("shadow", "Shadow"),
           ("5%", "5%"), ("25%", "25%"), ("50%", "50%"), ("100%", "100%")]


def chip(state: str) -> str:
    label, color = {"pass": ("✓" if PRINT else "pass", TEAL), "fail": ("✗" if PRINT else "fail", AMBER),
                    "wait": ("wait", GRAY)}.get(state, ("–", "none"))
    if color == "none":
        return "<span style='color:#888'>–</span>"
    return f"<span style='background:{color};padding:2px 10px;border-radius:10px;white-space:nowrap'>{label}</span>"


def verdict_chip(v: str) -> str:
    color = TEAL if v == "PROMOTED" else AMBER
    text = {"PROMOTED": "promoted", "ROLLED BACK": "rolled back", "BLOCKED": "blocked"}.get(v, v.lower())
    return f"<span style='background:{color};padding:2px 10px;border-radius:10px;white-space:nowrap'><b>{text}</b></span>"


def what_changed(change: dict) -> str:
    parts = [k.replace("@", " ") for k in change.get("instructions", []) if not k.endswith("1.0.0")]
    parts += [f"{k} model" for k in change.get("models", [])]
    return ", ".join(parts) or "code only"


if not SESSIONS.exists():
    st.error("No lab sessions yet. Start the API first (uvicorn aegis12_api:app --port 8050).")
    st.stop()
sessions = json.loads(SESSIONS.read_text())
with st.sidebar:
    st.title("Aegis")
    st.caption("Chapter 12 release pipeline")
    who = st.radio("Signed in as", list(sessions), format_func=lambda k: sessions[k]["label"])
headers = {"Authorization": f"Bearer {sessions[who]['token']}"}

try:
    health = requests.get(f"{API}/health", timeout=10).json()
except requests.RequestException:
    st.error(f"The API isn't answering at {API}.")
    st.stop()
if not health.get("ready"):
    st.info(health.get("error") or "Aegis is loading and running the releases. This takes about a minute.")
    time.sleep(3)
    st.rerun()
ov = requests.get(f"{API}/overview", headers=headers, timeout=120).json()

st.markdown("### Release pipeline")
(st.markdown if PRINT else st.caption)(f"Stable: {ov['stable']}. Draining: {', '.join(ov['draining']) or 'none'}.")
cell = f"padding:0.35rem {'0.4rem' if PRINT else '0.55rem'};text-align:left;vertical-align:middle;white-space:nowrap"
rows = ["<tr>" + "".join(f"<th style='{cell}'>{h}</th>" for h in
        ["Release"] + ([] if PRINT else ["What changed"]) + [c for _, c in COLUMNS] + ["Result"]) + "</tr>"]
for r in ov["releases"]:
    tds = [f"<b>{r['release']}</b>"] + ([] if PRINT else [r["change_text"]])
    tds += [chip(r["cells"].get(k, {}).get("state", "")) for k, _ in COLUMNS]
    tds.append(verdict_chip(r["verdict"]))
    rows.append("<tr>" + "".join(f"<td style='{cell}'>{t}</td>" for t in tds) + "</tr>")
st.markdown("<table style='border-collapse:collapse;border:none'>" + "".join(rows) + "</table>",
            unsafe_allow_html=True)
for r in ov["releases"]:
    failed = [(k, c["note"]) for k, c in r["cells"].items() if c["state"] == "fail"]
    end = (f"stopped at {failed[0][0]}: {failed[0][1]}" if failed else
           "was promoted" if r["verdict"] == "PROMOTED" else "is waiting")
    st.markdown(f"**{r['release']}** moved {r['change_text']} and {end}.")

if PRINT:
    st.stop()

tabs = st.tabs(["Canary", "In flight", "Error budgets", "Cost and routing", "Deploy"])
with tabs[0]:
    for key, rid in (("first", "r12.2"), ("second", "r12.4")):
        df = pd.DataFrame(ov["canary_rows"][key])
        if df.empty:
            continue
        summary = (df[df.arm == "canary"].groupby("weight")["decided"].agg(["count", "mean"])
                   .rename(columns={"count": "canary incidents", "mean": "decided"}))
        st.markdown(f"**{rid}**, the share of canary incidents the agents decided, by step")
        st.dataframe(summary.style.format({"decided": "{:.2f}"}), use_container_width=False)
with tabs[1]:
    st.caption("Every run is checkpointed with the release that started it, and resumes only there.")
    st.dataframe(pd.DataFrame(ov["runs"])[["incident", "release", "schema", "status", "started", "closed"]],
                 hide_index=True)
with tabs[2]:
    st.dataframe(pd.DataFrame(ov["slos"])[["name", "good", "target", "measured", "used", "owner"]]
                 .rename(columns={"used": "budget used"})
                 .style.format({"target": "{:.3f}", "measured": "{:.4f}", "budget used": "{:.0%}"}), hide_index=True)
    for line in ov["alerts"]:
        st.markdown(f"- {line}")
with tabs[3]:
    st.markdown("**Price per million tokens**, from dated GPU prices and your measured throughput")
    st.table(pd.DataFrame([{"model": m, "USD per million": f"{p:.3f}"} for m, p in ov["cost"]["prices"].items()]))
    st.markdown("**Routing policies on the golden set** (Investigation's calls)")
    st.dataframe(pd.DataFrame(ov["routing"]).T[["attack_recall", "benign_precision", "usd_per_1000", "share_31b", "gate"]]
                 .rename(columns={"usd_per_1000": "USD per 1,000", "share_31b": "on 31B"}))
    st.markdown(f"Chosen: **{ov['chosen']}**, the cheapest policy that passes the gate.")
with tabs[4]:
    for c in ov["deploy"]:
        st.markdown(f"{chip('pass' if c['ok'] else 'fail')} {c['check']}", unsafe_allow_html=True)
    st.caption("Services in compose.yaml: " + ", ".join(ov["services"]))
