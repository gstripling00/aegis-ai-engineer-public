"""The Chapter 9 console: the Streamlit front end for aegis9_api.py.

Run it from a terminal, in the folder that holds this file, after the API is running:

    streamlit run aegis9_ui.py --server.port 8521 --server.headless true

It has two views. **Incident ALT-1801** follows the team through the approval. **Requests** shows the router's
inbox. It holds no rules: it shows what the API sends and sends back what the signed-in person types or clicks.
Open it with ?print=1 for book figures (no sidebar, larger text), and ?view=requests for the requests view.
"""
import json
import os
import time
from pathlib import Path

import requests
import streamlit as st

API = os.environ.get("AEGIS9_API", "http://127.0.0.1:8020")
SESSIONS = Path(__file__).resolve().parent / "ui9_sessions.json"
NAVY, TEAL, AMBER, GRAY, INK = "#1F3A5F", "#4DB6A9", "#F2D27A", "#9AA5B1", "#1B1F24"
VIEWS = ["Incident ALT-1801", "Requests"]

PRINT = st.query_params.get("print") == "1"
NODE_PT = 24 if PRINT else 15
NODE_MARGIN = '"0.16,0.07"' if PRINT else '"0.08,0.04"'
st.set_page_config(page_title="Aegis | Chapter 9", layout="wide",
                   initial_sidebar_state="collapsed" if PRINT else "expanded")
if PRINT:
    # Streamlit sets graph text in CSS, which overrides Graphviz's fontsize; size it in graph units instead.
    st.markdown("<style>html {font-size: 22px;} "     # body text that still reads at 9 pt in a 5-inch figure
                "[data-testid=stAppDeployButton], [data-testid=stMainMenu], [data-testid=stSidebar], "
                "[data-testid=stSidebarCollapsedControl] {display: none;} "
                f"[data-testid=stGraphVizChart] g.node text, [data-testid=stGraphVizChart] g.edge text "
                f"{{font-size: {NODE_PT}px !important;}}</style>", unsafe_allow_html=True)

STAGE_LABEL = {"triage": "Triage", "investigation": "Investigation", "scope": "Blast\\nradius",
               "remediation": "Remediation", "approval": "Analyst\\napproval", "execute": "Execute",
               "reporting": "Reporting"}
STAGE_LOOK = {"done": f'style="rounded,filled" fillcolor="{TEAL}" color="{TEAL}" fontcolor="{INK}"',
              "waiting": f'style="rounded,filled,bold" fillcolor="{AMBER}" color="{NAVY}" penwidth=2 fontcolor="{INK}"',
              "pending": f'style="rounded" color="{GRAY}" fontcolor="{GRAY}"'}
FINDING_LOOK = {"confirmed": f'style=filled fillcolor="{NAVY}" color="{NAVY}" fontcolor="white"',
                "suspected": f'style=filled fillcolor="{AMBER}" color="{AMBER}" fontcolor="{INK}"',
                "clear": f'style=filled fillcolor="white" color="{GRAY}" fontcolor="{INK}"',
                "shared": f'style="dashed" color="{GRAY}" fontcolor="{GRAY}"'}
ACTION_LABEL = {"revoke_sessions": "Revoke sessions", "require_password_reset": "Reset password",
                "block_ip": "Block IP"}
ROUTE = {"revoke_sessions": "MCP server", "block_ip": "MCP server",
         "require_password_reset": "Identity agent (A2A)"}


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


def stage_dot(stages):
    lines = ["digraph team {", "rankdir=LR; bgcolor=transparent; margin=0; "
             + ("ranksep=0.2; nodesep=0.1;" if PRINT else "ranksep=0.3; nodesep=0.25;"),
             f'node [shape=box fontname="Helvetica" fontsize={NODE_PT} margin={NODE_MARGIN}];',
             f'edge [color="{GRAY}" fontname="Helvetica" fontsize={NODE_PT - 3} fontcolor="{GRAY}"];']
    lines += [f'"{s}" [label="{STAGE_LABEL[s]}" {STAGE_LOOK[state]}];' for s, state in stages.items()]
    order = list(stages)
    lines += [f'"{a}" -> "{b}"' + ";"
              for a, b in zip(order, order[1:])]
    back = "" if PRINT else ' label="reject an action"'        # print: the arrow alone, so the labels stay large
    lines.append(f'"approval" -> "remediation" [style=dashed constraint=false tailport=s headport=s{back}];')
    return "\n".join(lines + ["}"])


def short(node):
    kind, key = node.split(":", 1)
    return {"user": key, "ip": key, "device": key}[kind]


def radius_dot(radius, edges, findings, shared):
    status = {f["entity"]: f["status"] for f in findings}
    lines = ["graph radius {", "rankdir=LR; bgcolor=transparent; ranksep=1.2; nodesep=0.12; margin=0;",
             f'node [fontname="Helvetica" fontsize={NODE_PT - 2} margin={NODE_MARGIN}];',
             f'edge [color="{GRAY}"];']
    for node, hops in radius.items():
        shape = {"user": "box", "ip": "ellipse", "device": "component"}[node.split(":", 1)[0]]
        look = FINDING_LOOK["shared" if node in shared else status.get(node, "clear")]
        if hops == 0:
            look = FINDING_LOOK["confirmed"] + " penwidth=3"
        label = short(node) + ("\\n(shared VPN, not walked)" if node in shared else "")
        lines.append(f'"{node}" [shape={shape} label="{label}" {look}];')
    for hop in sorted(set(radius.values())):          # one column per hop: 0, 1, 2
        lines.append("{rank=same; " + " ".join(f'"{n}";' for n, h in radius.items() if h == hop) + "}")
    for a, b in edges:
        if a in radius and b in radius and radius[a] != radius[b]:
            a, b = sorted((a, b), key=lambda n: radius[n])   # draw from the nearer hop to the farther one
            lines.append(f'"{a}" -- "{b}"' + (' [style=dashed]' if a in shared or b in shared else "") + ";")
    return "\n".join(lines + ["}"])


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



# ---------------------------------------------------------------- who is signed in, and which view
if not SESSIONS.exists():
    st.error("No lab sessions yet. Start the API first (uvicorn aegis9_api:app --port 8020).")
    st.stop()
sessions = json.loads(SESSIONS.read_text())
asked = "Requests" if st.query_params.get("view") == "requests" else VIEWS[0]
with st.sidebar:
    st.title("Aegis")
    st.caption("Chapter 9 console")
    view = st.radio("View", VIEWS, index=VIEWS.index(asked))
    who = st.radio("Signed in as", list(sessions), format_func=lambda k: sessions[k]["label"])
    st.caption("The lab's stand-in for single sign-on. The API checks these credentials on every request, and your "
               "channel comes from who you are, never from what you type.")
headers = {"Authorization": f"Bearer {sessions[who]['token']}"}

health, err = call("GET", "/health", {})
if err:
    st.error(err)
    st.stop()
if not health.get("ready"):
    st.info(health.get("error") or "Aegis is loading. This takes about thirty seconds.")
    time.sleep(2)
    st.rerun()

if view == VIEWS[0]:
    with st.sidebar:
        if st.button("Start ALT-1801 from the beginning", type="primary", width="stretch"):
            _, err = call("POST", "/incident/start", headers)
            if err:
                st.error(err)
            st.session_state.pop("review", None)
            st.rerun()
        st.caption("Resets the simulated identity provider and firewall, then runs the team until it needs an analyst.")

    case, err = call("GET", "/incident", headers)
    if err:
        st.error(err)
        st.stop()

    st.markdown("### Incident ALT-1801 · userid123 from 198.51.100.4" if PRINT else
                "### Incident ALT-1801 · userid123 signed in from 198.51.100.4 on an unknown device")
    if not case.get("started"):
        st.info("Nothing has run yet. Choose **Start ALT-1801 from the beginning** in the sidebar.")
        st.stop()

    status = ("Waiting for an analyst" if case["question"] else "Contained" if case["executions"] else
              "Finished" if case["finished"] else "Running")
    st.caption(f"Status: **{status}** · trace {case['trace_id']}")

    st.markdown("##### Where the run is")
    st.graphviz_chart(stage_dot(case["stages"]), width="stretch")

    # ---------------------------------------------------------------- the plan and the approval
    plans = case["plans"]
    plan = plans[-1]["plan"] if plans else None
    if plan:
        st.markdown(f"##### Containment plan v{plans[-1]['version']}"
                    + (f" · proposed again after you rejected {len(plans[-1]['after_rejecting'])} action"
                       + ("s" if len(plans[-1]['after_rejecting']) != 1 else "") if plans[-1]["after_rejecting"] else ""))
        question = case["question"]
        keep = {}
        widths = [1.0, 2.0, 2.3, 2.7, 2.2]
        header = st.columns(widths)
        for col, text in zip(header, ["Keep", "Action", "Target", "Why", "Runs through"]):
            col.markdown(f"**{text}**")
        for i, a in enumerate(plan["actions"]):
            c = st.columns(widths)
            keep[i] = c[0].checkbox("approve", value=True, key=f"keep-{plans[-1]['version']}-{i}",
                                    label_visibility="collapsed", disabled=question is None)
            c[1].write(ACTION_LABEL[a["action"]])
            c[2].write(f"`{short(a['target'])}`")
            c[3].write(a["reason"].replace("sign-in(s)", "sign-in" if a["reason"].startswith("1 ") else "sign-ins"))
            if not PRINT:
                c[3].caption("cites " + ", ".join(a["evidence_ids"]))
            c[4].write(ROUTE[a["action"]])
        st.caption("Watch only, no action: " + ", ".join(f"`{short(w)}`" for w in plan["watch_only"]))
        for r in case["rejected_actions"]:
            st.caption(f"Rejected earlier: {ACTION_LABEL[r['action']]} on `{short(r['target'])}`")
        if question:
            reason = st.text_input("Reason for any rejection (kept in the audit trail)",
                                   value="Partner hosting range. Network team blocks it at the edge.")
            rejected = [[a["action"], a["target"]] for i, a in enumerate(plan["actions"]) if not keep[i]]
            label = "Approve this plan" if not rejected else f"Reject {len(rejected)} action(s) and ask for a smaller plan"
            if st.button(label, type="primary"):
                result, err = call("POST", "/incident/answer", headers, json={"reject": rejected, "reason": reason})
                if err:
                    st.error(err)
                else:
                    st.rerun()
            refused = [e for e in case["log"] if e["data"].get("refused")]
            if refused:
                st.warning(f"The team graph refused an answer: {refused[-1]['data']['refused']}. It is still waiting for an analyst.")

    # ---------------------------------------------------------------- blast radius and findings
    left, right = st.columns([3, 2])
    with left:
        st.markdown("##### Blast radius · two hops, last 30 days")
        st.graphviz_chart(radius_dot(case["radius"], case["edges"], case["findings"], case["shared"]),
                          width="stretch")
        st.caption("Navy is confirmed, amber is suspected, white is clear. The dashed node is shared infrastructure, "
                   "on the stop-list, so the walk never passes through it.")
    with right:
        st.markdown("##### What the workers found")
        st.dataframe([{"entity": f["entity"], "status": f["status"], "reason": f["reason"]} for f in case["findings"]],
                     hide_index=True, width="stretch")

    # ---------------------------------------------------------------- what ran
    if case["executions"]:
        st.markdown("##### What ran")
        st.dataframe([{"action": ACTION_LABEL[r["action"]], "target": short(r["target"]),
                       "result": r["result"].get("state") or r["result"].get("error") or
                       ", ".join(f"{k}={v}" for k, v in r["result"].items() if k != "trace_id"),
                       "replayed": r["replayed"]} for r in case["executions"]], hide_index=True, width="stretch")

    if case.get("reports"):
        st.markdown("##### Reports, checked before they left")
        cols = st.columns(len(case["reports"]))
        for col, report in zip(cols, case["reports"]):
            col.markdown(f"**{report['audience'].upper() if report['audience'] == 'ciso' else report['audience'].title()}**")
            for claim in report.get("claims", [report.get("held", "")]):
                col.markdown(f"- {claim}")

    if not PRINT:
        tabs = st.tabs(["Team review (group chat)", "Swarm", "Systems after containment", "Event log"])
        with tabs[0]:
            st.caption("Three reviewers take turns on the current plan. A manager stops after three turns and "
                       "validates the result like any other plan. The review advises; it doesn't approve.")
            if st.button("Run the review"):
                st.session_state["review"], err = call("POST", "/incident/review", headers)
                if err:
                    st.error(err)
            if st.session_state.get("review"):
                for line in st.session_state["review"]["transcript"]:
                    st.write(line)
                rec = st.session_state["review"]["recommendation"]
                st.write("Recommendation: " + ", ".join(f"{ACTION_LABEL[a['action']]} `{short(a['target'])}`"
                                                        for a in rec["actions"]))
        with tabs[1]:
            st.caption("No supervisor. Investigation hands IP addresses to a threat-intelligence agent, which hands "
                       "back any new accounts. The hop limit keeps the walk finite.")
            limit = st.slider("Hop limit", 1, 30, 6)
            out, err = call("GET", "/incident/swarm", headers, params={"limit": limit})
            if out:
                st.write(f"**{out['hops']} hops**, stopped because {out['stopped']}.")
                if out["outside_radius"]:
                    st.write("Visited outside the blast radius: " + ", ".join(f"`{short(n)}`" for n in out["outside_radius"]))
                st.code("\n".join(out["notes"]), language=None)
        with tabs[2]:
            sysinfo, err = call("GET", "/systems", headers)
            if sysinfo:
                st.markdown("**Identity provider sessions**")
                st.dataframe(sysinfo["sessions"], hide_index=True, width="stretch")
                st.markdown("**Firewall block list:** " + (", ".join(sysinfo["blocks"]) or "empty"))
                st.markdown("**Execution records**")
                st.dataframe([{k: v for k, v in r.items() if k != "key"} for r in sysinfo["executions"]],
                             hide_index=True, width="stretch")
        with tabs[3]:
            for e in reversed(case["log"]):
                st.text(f"{time.strftime('%H:%M:%S', time.localtime(e['at']))}  {e['type']:14} "
                        + json.dumps(e["data"]))

else:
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

    def clip(text, n=48):
        return text if len(text) <= n else text[: n - 1].rsplit(" ", 1)[0] + "…"

    if PRINT:                                       # four columns, so the text stays large in print
        widths = [3.0, 1.35, 2.0, 2.4]
        head = st.columns(widths)
        for col, label in zip(head, ["Request", "Route", "Decided by", "Result"]):
            col.markdown(f"**{label}**")
        for row in rows:
            c = st.columns(widths)
            c[0].markdown(f"**{CHANNEL.get(row['channel'], row['channel'])}** · {clip(row['text'], 40)}")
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
