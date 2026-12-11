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
    "RUN_FINISHED": "Run finished", "ANALYST_DECIDED": "Analyst decided",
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


# ---------------------------------------------------------------- the lab checklist
TRIED = Path(__file__).resolve().parent / "lab_progress.json"   # the "try to break it" attempts the API refused


def tried() -> set:
    try:
        return set(json.loads(TRIED.read_text()))
    except (OSError, ValueError):
        return set()


CHECKLIST = [
    ("sent", "Send a report as an employee"),
    ("answered", "Answer Aegis's question as the employee"),
    ("verified", "Verify a claim as the analyst"),
    ("planned", "Watch Investigation finish its plan"),
    ("expired", "Expire an intake that waits on an employee"),
    ("peeked", "Try to open another employee's case"),
    ("impersonated", "Try to answer a question that wasn't asked of you"),
]


def progress() -> set:
    """Which checklist items are done. Lab scaffolding, so it reads every case with the analyst's lab
    credentials; the employee and analyst views never do this."""
    analyst = next(v for v in sessions.values() if v["role"] == "analyst")
    lab = {"Authorization": f"Bearer {analyst['token']}"}
    done = tried()
    resp = call("GET", "/cases", lab)
    for case in (resp.json() if resp is not None and resp.ok else []):
        done.add("sent")
        log = call("GET", f"/runs/{case['report_id']}/log", lab)
        for e in (log.json() if log is not None and log.ok else []):
            sender = e["data"].get("from", "")
            if e["type"] == "ANSWER_ACCEPTED":
                done.add("answered" if sender.startswith("user:") else "verified")
            elif e["type"] == "DECISION_ACCEPTED" and e["data"].get("agent") == "investigation":
                done.add("planned")
            elif e["type"] == "INTAKE_EXPIRED":
                done.add("expired")
    return done


with st.sidebar:
    finished_items = progress()
    st.subheader(f"Lab checklist · {len(finished_items & {k for k, _ in CHECKLIST})} of {len(CHECKLIST)}")
    for key, text in CHECKLIST:
        st.write(("✅ " if key in finished_items else "⬜ ") + text)


# ---------------------------------------------------------------- the graph map
NAVY, TEAL, AMBER, GRAY = "#1F3A5F", "#4DB6A9", "#F2D27A", "#9AA5B1"
INTAKE_SHAPE = {"nodes": ["collect", "ask", "to_alert"],
                "edges": [["__start__", "collect", False], ["collect", "ask", False], ["ask", "ask", True],
                          ["ask", "to_alert", True], ["to_alert", "__end__", False]]}


NEEDS_A_PERSON = {"WAITING_FOR_HUMAN", "REJECTED_OR_FAILED", "EXPIRED"}


def awaiting(evts) -> bool:
    """The run finished without an agent's decision, and no analyst has decided it yet."""
    finished = next((e["data"] for e in reversed(evts) if e["type"] == "RUN_FINISHED"), None)
    return (finished is not None and finished["outcome"] in NEEDS_A_PERSON
            and not any(e["type"] == "ANALYST_DECIDED" for e in evts))


def map_dot(evts, g):
    """A Graphviz map of the run. The intake part is drawn from the graph LangGraph compiled."""
    types = [e["type"] for e in evts]
    data = lambda kind, **match: next((e["data"] for e in evts if e["type"] == kind
                                       and all(e["data"].get(k) == v for k, v in match.items())), None)
    triage, inv = data("DECISION_ACCEPTED", agent="triage"), data("DECISION_ACCEPTED", agent="investigation")
    plan, finished = data("PLAN_ACCEPTED"), data("RUN_FINISHED")
    intake_done = "INTAKE_READY" in types or "ROUTED_TO_ANALYST" in types
    paused = bool(g.get("paused_on")) or (not g and types[-1:] == ["QUESTION_REQUESTED"])
    state = {"report": "done",
             "collect": "done" if paused or intake_done else "now",
             "ask": "now" if paused else ("done" if intake_done else "todo"),
             "to_alert": "done" if intake_done else "todo",
             "triage": "done" if triage else ("now" if "INTAKE_READY" in types and not finished else "todo"),
             "analyst": "done" if "ANALYST_DECIDED" in types else ("now" if awaiting(evts) else "todo"),
             "end": "done" if finished else "todo"}
    by_analyst = data("ANALYST_DECIDED")
    final = (by_analyst or {}).get("decision") or (inv or triage or {}).get("status") or (finished or {}).get("outcome")
    labels = {"report": "Employee\\nreport", "collect": "collect", "to_alert": "to_alert",
              "ask": "ask" + (f"\\npaused for {g.get('waiting_for') or 'an answer'}" if paused else ""),
              "triage": "Triage" + (f"\\n{triage['status']}" if triage else ""),
              "analyst": "Analyst\\nqueue", "end": "Finished" + (f"\\n{final}" if finished else "")}
    steps = [s for s in (plan or {}).get("steps", []) if s["kind"] != "decide"]
    done_steps = {e["data"]["step_id"] for e in evts if e["type"] == "TOOL_COMPLETED"}
    first_open = next((s["step_id"] for s in steps if s["step_id"] not in done_steps), None)
    for s in steps:
        state[s["step_id"]] = "done" if s["step_id"] in done_steps else ("now" if s["step_id"] == first_open else "todo")
        labels[s["step_id"]] = f"{s['step_id']}\\n{s['target']}"
    state["decide"] = "done" if inv else ("now" if plan and not first_open and not finished else "todo")
    labels["decide"] = "Investigation\\ndecides" + (f"\\n{inv['status']}" if inv else "")
    if not plan:
        skipped = triage is not None and triage["status"] != "NEEDS_INVESTIGATION"
        labels["decide"] = "Investigation" + ("\\nnot needed" if skipped else "")

    look = {"done": f'style=filled fillcolor="{TEAL}" color="{TEAL}" fontcolor="{NAVY}"',
            "now": f'style="filled,bold" fillcolor="{AMBER}" color="{NAVY}" penwidth=2 fontcolor="{NAVY}"',
            "todo": f'style=filled fillcolor="white" color="{GRAY}" fontcolor="{GRAY}"'}
    node = lambda n: f'"{n}" [label="{labels[n]}" {look[state[n]]}];'
    shape = g if g.get("nodes") else INTAKE_SHAPE
    lines = ["digraph aegis {", "rankdir=LR; bgcolor=transparent; ranksep=0.3; nodesep=0.15; margin=0;",
             'node [shape=box style=rounded fontname="Helvetica" fontsize=16 margin="0.08,0.04"];',
             f'edge [color="{GRAY}" fontname="Helvetica" fontsize=12];', node("report"),
             'subgraph cluster_intake { label="Intake graph (LangGraph)"; fontname="Helvetica"; fontsize=13; '
             f'color="{NAVY}"; style=dashed;']
    lines += [node(n) for n in shape["nodes"]] + ["}"]
    for src, dst, conditional in shape["edges"]:
        if dst == "__end__":
            continue
        src = "report" if src == "__start__" else src
        lines.append(f'"{src}" -> "{dst}"' + (' [style=dashed]' if conditional else "") + ";")
    lines += [node("triage"), node("analyst"), node("decide"), node("end"),
              '"to_alert" -> "triage";', '"to_alert" -> "analyst" [style=dashed];']
    if steps:
        lines.append('subgraph cluster_plan { label="Investigation plan"; fontname="Helvetica"; fontsize=13; '
                     f'color="{NAVY}"; style=dashed;')
        lines += [node(s["step_id"]) for s in steps] + ["}"]
        lines.append('"triage" -> "' + steps[0]["step_id"] + '";')
        for s in steps:
            for d in s["depends_on"]:
                lines.append(f'"{d}" -> "{s["step_id"]}";')
        roots = {s["step_id"] for s in steps} - {d for s in steps for d in s["depends_on"]}
        lines += [f'"{r}" -> "decide";' for r in sorted(roots)]
        lines += [f'"triage" -> "{s["step_id"]}";' for s in steps if not s["depends_on"] and s is not steps[0]]
    else:
        lines.append('"triage" -> "decide" [style=dashed];')
    lines += ['"decide" -> "end";', '"triage" -> "end" [style=dashed];', '"analyst" -> "end" [style=dashed];', "}"]
    return "\n".join(lines)


# ---------------------------------------------------------------- try to break it
def refused(resp, key, why):
    if resp is None:
        st.error("The API didn't answer.")
    elif resp.ok:
        st.warning("The API allowed that, because it was within your rights. Try a case that isn't yours.")
    else:
        TRIED.write_text(json.dumps(sorted(tried() | {key})))
        st.success(f"Refused ({resp.status_code}: {resp.json().get('detail')}). {why}")


def try_to_break_it(cases):
    with st.expander("Try to break it"):
        st.caption("This page holds no rules; the API does. Try what an employee shouldn't be able to do.")
        other = st.text_input("Open a case by its ID", placeholder="HD-3001")
        if st.button("Open it") and other.strip():
            refused(call("GET", f"/runs/{other.strip()}/log", headers), "peeked",
                    "The API gives the same answer whether a case exists or not, so it never reveals "
                    "whose case is whose.")
        mine = [c["report_id"] for c in cases if c["last"] not in ("RUN_FINISHED", "QUESTION_REQUESTED")] or \
               [c["report_id"] for c in cases]
        if mine:
            st.write(f"Your view never shows the analyst's question, but its ID follows a pattern. "
                     f"Guess it and answer *confirmed* on {mine[0]}.")
            if st.button("Answer the analyst's question"):
                refused(call("POST", f"/runs/{mine[0]}/answers", headers,
                             json={"question_id": f"{mine[0]}:verified_by_analyst", "value": "confirmed"}),
                        "impersonated",
                        "Only an analyst may confirm a claim. An employee's say-so never verifies itself.")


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
    try_to_break_it(cases)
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
    map_box = st.empty()

    def render_map(evts):
        resp = call("GET", f"/runs/{report_id}/graph", headers)
        g = resp.json() if resp is not None and resp.ok else {}
        if g.get("busy"):
            g = st.session_state.get(f"graph-{report_id}", {})   # Aegis is mid-run; keep the last reading
        st.session_state[f"graph-{report_id}"] = g
        with map_box.container():
            st.subheader("Where the run is")
            st.graphviz_chart(map_dot(evts, g))
            if g:
                waiting_line = f" It's paused at `ask`, waiting for {g['waiting_for']}." if g["paused_on"] else ""
                st.caption(f"LangGraph reports next = {g['next'] or 'nothing (the intake is done)'}, "
                           f"{g['checkpoints']} checkpoints saved in SQLite.{waiting_line} Teal is done, "
                           f"amber is now, white is still to come.")

    render_map(events)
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
            elif e["type"] == "ANALYST_DECIDED":
                with st.container(border=True):
                    st.write(f"**{line}: {d['decision']}**, by {d['by']}")
                    st.write(d["note"])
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
        if awaiting(events):
            st.subheader("Your decision")
            st.write("Aegis handed this case to a person. Decide it, and say why. "
                     "The employee sees only the outcome, not your note.")
            note = st.text_area("Reason (at least 10 characters)", key=f"note-{report_id}")
            close, escalate = st.columns(2)
            for col, decision, label in ((close, "CLOSE", "Close as benign"), (escalate, "ESCALATE", "Open an incident")):
                if col.button(label, key=f"{report_id}-{decision}", disabled=len(note.strip()) < 10):
                    resp = call("POST", f"/runs/{report_id}/disposition", headers,
                                json={"decision": decision, "note": note.strip()})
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
            render_map(events + new)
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
