"""Aegis in a browser: the Streamlit front end for the Chapter 7 UI.

Run it from a terminal, in the folder that holds this file, after aegis_api.py is running:

    streamlit run aegis_ui.py --server.port 8501 --server.headless true

It holds no rules. It shows what the API sends this viewer and sends back what the viewer clicks.
The API decides who may see and answer what; the "Signed in as" menu only picks which lab
credentials to present, standing in for your company's single sign-on.
"""
import json
import os
import time
from pathlib import Path

import requests
import streamlit as st

API = os.environ.get("AEGIS_API", "http://127.0.0.1:8000")
SESSIONS = Path(__file__).resolve().parent / "ui_sessions.json"
LABELS = {
    "INTAKE_RECEIVED": "Report received", "QUESTION_REQUESTED": "Question asked",
    "ANSWER_ACCEPTED": "Answer accepted", "INTAKE_READY": "Intake complete",
    "INTAKE_EXPIRED": "Intake expired", "ROUTED_TO_ANALYST": "Routed to an analyst",
    "DECISION_ACCEPTED": "Decision accepted", "DECISION_REJECTED": "Decision rejected",
    "PLAN_ACCEPTED": "Plan accepted", "TOOL_COMPLETED": "Step finished", "PLAN_REVISED": "Plan revised",
    "RUN_FINISHED": "Run finished",
}

st.set_page_config(page_title="Aegis", page_icon=None, layout="wide")


def call(method, path, headers, **kwargs):
    try:
        return requests.request(method, f"{API}{path}", headers=headers, timeout=15, **kwargs)
    except requests.RequestException:
        return None


def open_question(events, viewer_role, user_id):
    """The newest question this viewer may answer, if it hasn't been answered."""
    answered = {e["data"]["question_id"] for e in events if e["type"] == "ANSWER_ACCEPTED"}
    finished = any(e["type"] in ("RUN_FINISHED", "INTAKE_EXPIRED") for e in events)
    for e in reversed(events):
        if e["type"] == "QUESTION_REQUESTED" and e["data"]["question_id"] not in answered and not finished:
            to = e["data"].get("to", f"user:{user_id}")      # employees only ever receive their own
            if viewer_role == "employee" or to == "analyst":
                return e["data"]
            return {**e["data"], "for_someone_else": True}
    return None


WAIT = float(os.environ.get("AEGIS_UI_WAIT", "10"))   # seconds to hold the stream open with nothing new


def stream_until_pause(report_id, headers, after, placeholder, render):
    """Read the server-sent events and redraw as they arrive, until a question, the end, or a quiet spell.

    Returns the new events, so the caller reruns the page only when something changed."""
    events = []
    try:
        with requests.get(f"{API}/runs/{report_id}/events", params={"after": after}, headers=headers,
                          stream=True, timeout=(5, WAIT)) as resp:
            started = time.time()
            for line in resp.iter_lines(decode_unicode=True):
                if line and line.startswith("data: "):
                    event = json.loads(line[6:])
                    events.append(event)
                    with placeholder.container():
                        render(events)
                    if event["type"] in ("QUESTION_REQUESTED", "RUN_FINISHED"):
                        break
                if time.time() - started > WAIT:
                    break
    except requests.RequestException:
        pass
    return events


def waiting(text):
    st.caption(text)
    if st.button("Refresh"):
        st.rerun()


# ---------------------------------------------------------------- who is signed in
if not SESSIONS.exists():
    st.error("No lab sessions yet. Start the API first (uvicorn aegis_api:app --port 8000).")
    st.stop()
sessions = json.loads(SESSIONS.read_text())
with st.sidebar:
    st.title("Aegis")
    who = st.radio("Signed in as", list(sessions), format_func=lambda k: sessions[k]["label"])
    st.caption("The lab's stand-in for single sign-on. The API checks these credentials on every request.")
me = sessions[who]
headers = {"Authorization": f"Bearer {me['token']}"}

health = call("GET", "/health", {})
if health is None:
    st.error(f"The Aegis API isn't answering at {API}. Start it in the terminal first.")
    st.stop()
status = health.json()
with st.sidebar:
    st.caption(f"Model: {status.get('model') or 'loading'} ({status.get('mode')})")
if not status.get("ready"):
    st.info(status.get("error") or "Aegis is loading. This takes a few seconds.")
    time.sleep(2)
    st.rerun()


# ---------------------------------------------------------------- employee view
def employee_view():
    st.header("Report a security concern")
    with st.form("report", clear_on_submit=True):
        text = st.text_area("What happened?", max_chars=500,
                            placeholder="For example: I got a phone prompt to approve a sign-in I didn't ask for.")
        if st.form_submit_button("Send to the security team") and text.strip():
            resp = call("POST", "/reports", headers, json={"text": text})
            if resp is not None and resp.ok:
                st.session_state["case"] = resp.json()["report_id"]
            else:
                st.error(resp.json().get("detail") if resp is not None else "The API didn't answer.")
    cases = call("GET", "/cases", headers).json()
    if not cases:
        return
    ids = [c["report_id"] for c in cases]
    current = st.session_state.get("case", ids[0])
    report_id = st.selectbox("Your reports", ids, index=ids.index(current) if current in ids else 0)
    events = call("GET", f"/runs/{report_id}/log", headers).json()

    def render(evts):
        for e in evts:
            d = e["data"]
            if e["type"] == "INTAKE_RECEIVED":
                st.chat_message("user").write(d["text"])
            elif e["type"] == "QUESTION_REQUESTED":
                st.chat_message("assistant").write(d["question"])
            elif e["type"] == "ANSWER_ACCEPTED":
                st.chat_message("user").write(d["value"].replace("_", " "))
            elif "status" in d:
                st.chat_message("assistant").write(d["status"])

    placeholder = st.empty()
    with placeholder.container():
        render(events)
    question = open_question(events, "employee", me["id"])
    if question:
        cols = st.columns(len(question["choices"]))
        for col, choice in zip(cols, question["choices"]):
            if col.button(choice.replace("_", " "), key=f"{question['question_id']}-{choice}"):
                resp = call("POST", f"/runs/{report_id}/answers", headers,
                            json={"question_id": question["question_id"], "value": choice})
                if resp is not None and not resp.ok:
                    st.error(resp.json().get("detail"))
                st.rerun()
    elif not any(e["type"] == "RUN_FINISHED" for e in events):
        if stream_until_pause(report_id, headers, events[-1]["seq"] if events else 0, placeholder,
                              lambda new: render(events + new)):
            st.rerun()
        waiting("The security team is working on your report. This page updates while it's open; "
                "press Refresh if it has been quiet for a while.")


# ---------------------------------------------------------------- analyst view
def analyst_view():
    st.header("SOC analyst console")
    cases = call("GET", "/cases", headers).json()
    if not cases:
        st.info("No reports yet. Sign in as an employee and send one.")
        return
    labels = {c["report_id"]: f"{c['report_id']} · {c['user_id']} · {LABELS.get(c['last'], c['last'])}" for c in cases}
    report_id = st.selectbox("Case", list(labels), format_func=labels.get)
    events = call("GET", f"/runs/{report_id}/log", headers).json()
    left, right = st.columns([2, 3])

    def render_plan(evts):
        plan = next((e["data"] for e in evts if e["type"] == "PLAN_ACCEPTED"), None)
        if not plan:
            st.caption("No plan yet. Investigation plans after Triage asks for it.")
            return
        done = {e["data"]["step_id"] for e in evts if e["type"] == "TOOL_COMPLETED"}
        decided = any(e["type"] == "DECISION_ACCEPTED" and e["data"].get("agent") == "investigation" for e in evts)
        st.caption(f"From {plan['source']}")
        for s in plan["steps"]:
            mark = "✅" if s["step_id"] in done or (s["kind"] == "decide" and decided) else "⬜"
            after = f" (after {', '.join(s['depends_on'])})" if s["depends_on"] and s["kind"] != "decide" else ""
            st.write(f"{mark} {s['step_id']} {s['target']}{after}")
        for e in evts:
            if e["type"] == "PLAN_REVISED":
                st.warning(f"Plan revised at {e['data'].get('step')}: {e['data'].get('change')}")

    def render_timeline(evts):
        for e in evts:
            d = e["data"]
            line = LABELS.get(e["type"], e["type"])
            if e["type"] == "INTAKE_RECEIVED":
                st.write(f"**{line}** from {d['user_id']}: “{d['text']}”")
            elif e["type"] == "QUESTION_REQUESTED":
                st.write(f"**{line}** to {d['to']}: {d['question']}")
            elif e["type"] == "ANSWER_ACCEPTED":
                st.write(f"**{line}** from {d['from']}: {d['value']}")
            elif e["type"] == "INTAKE_READY":
                st.write(f"**{line}**, alert {d['alert_id']}" +
                         (f"; unresolved: {', '.join(d['unresolved'])}" if d["unresolved"] else ""))
            elif e["type"] == "ROUTED_TO_ANALYST":
                st.error(f"**{line}**: missing {', '.join(d['missing'])}")
            elif e["type"] == "DECISION_ACCEPTED":
                with st.container(border=True):
                    st.write(f"**{d['agent'].capitalize()}: {d['status']}**, risk {d['risk_level']}")
                    st.write(d["reason"])
                    st.caption("Evidence: " + ", ".join(d["evidence_ids"]))
            elif e["type"] == "TOOL_COMPLETED":
                st.write(f"{line}: {d['step_id']} {d['tool']}" + (f" ({d['items']} item{'s' if d['items'] != 1 else ''})" if d.get("items") is not None else ""))
            elif e["type"] == "RUN_FINISHED":
                st.write(f"**{line}**: {d['outcome']}")
            elif e["type"] != "PLAN_ACCEPTED":
                st.write(f"**{line}**")

    with left:
        st.subheader("Investigation plan")
        plan_box = st.empty()
        with plan_box.container():
            render_plan(events)
        question = open_question(events, "analyst", None)
        if question and not question.get("for_someone_else"):
            st.subheader("Question for you")
            st.write(question["question"])
            for choice in question["choices"]:
                if st.button(choice.replace("_", " "), key=f"{question['question_id']}-{choice}"):
                    resp = call("POST", f"/runs/{report_id}/answers", headers,
                                json={"question_id": question["question_id"], "value": choice})
                    if resp is not None and not resp.ok:
                        st.error(resp.json().get("detail"))
                    st.rerun()
        elif question:
            st.subheader("Waiting on the employee")
            st.write(question["question"])
            if st.button("Expire this intake now", help="What the scheduler does when the deadline passes"):
                resp = call("POST", f"/runs/{report_id}/expire", headers)
                if resp is not None and not resp.ok:
                    st.error(resp.json().get("detail"))
                st.rerun()
    with right:
        st.subheader("Timeline")
        timeline = st.empty()
        with timeline.container():
            render_timeline(events)
    if not question and not any(e["type"] == "RUN_FINISHED" for e in events):
        def redraw(new):
            with plan_box.container():
                render_plan(events + new)
            with timeline.container():
                render_timeline(events + new)
        if stream_until_pause(report_id, headers, events[-1]["seq"] if events else 0, st.empty(),
                              lambda new: redraw(new)):
            st.rerun()
        waiting("Nothing new on this case. Press Refresh to check again.")


if me["role"] == "employee":
    employee_view()
else:
    analyst_view()
