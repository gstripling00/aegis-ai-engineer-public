"""The Chapter 8 analyst console: the Streamlit front end for aegis8_api.py.

Run it from a terminal, in the folder that holds this file, after the API is running:

    streamlit run aegis8_ui.py --server.port 8511 --server.headless true

It holds no rules. It shows what the API sends and sends back what the analyst clicks.
Open it with ?print=1 for book figures: no sidebar menu, larger graph labels.
"""
import json
import os
import time
from pathlib import Path

import requests
import streamlit as st

API = os.environ.get("AEGIS8_API", "http://127.0.0.1:8010")
SESSIONS = Path(__file__).resolve().parent / "ui8_sessions.json"
NAVY, TEAL, AMBER, GRAY, INK = "#1F3A5F", "#4DB6A9", "#F2D27A", "#9AA5B1", "#1B1F24"

PRINT = st.query_params.get("print") == "1"
NODE_PT = 24 if PRINT else 15
NODE_MARGIN = '"0.16,0.07"' if PRINT else '"0.08,0.04"'
st.set_page_config(page_title="Aegis | Chapter 8", page_icon=None, layout="wide",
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


def call(method, path, headers, **kwargs):
    try:
        resp = requests.request(method, f"{API}{path}", headers=headers, timeout=60, **kwargs)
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


# ---------------------------------------------------------------- who is signed in
if not SESSIONS.exists():
    st.error("No lab sessions yet. Start the API first (uvicorn aegis8_api:app --port 8010).")
    st.stop()
sessions = json.loads(SESSIONS.read_text())
keys = list(sessions)
with st.sidebar:
    st.title("Aegis")
    st.caption("Chapter 8 analyst console")
    who = st.radio("Signed in as", keys, format_func=lambda k: sessions[k]["label"])
    st.caption("The lab's stand-in for single sign-on. The API checks these credentials on every request.")
me = sessions[who]
headers = {"Authorization": f"Bearer {me['token']}"}

health, err = call("GET", "/health", {})
if err:
    st.error(err)
    st.stop()
if not health.get("ready"):
    st.info(health.get("error") or "Aegis is loading. This takes about twenty seconds.")
    time.sleep(2)
    st.rerun()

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
    tabs = st.tabs(["Team review (group chat)", "Swarm", "Systems after containment", "Team documents", "Event log"])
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
        st.caption("Remediation and Reporting read documents other teams own. Each team runs its own ingestion "
                   "framework, and every document passes Aegis's gate before it reaches the shared index.")
        docs, err = call("GET", "/knowledge/teams", headers)
        if err:
            st.error(err)
        else:
            st.dataframe([{"team": k, "owner": t["owner"], "arrives as": t["arrives_as"], "framework": t["framework"],
                           "read by": t["reader"]} for k, t in docs["teams"].items()], hide_index=True, width="stretch")
            for item in docs["quarantined"]:
                st.warning(f"**Held by the gate:** {item['document']}. {item['reason']}. Nothing from it is in the index.")
            st.markdown("**Syncs so far**")
            st.dataframe([{"team": r["team"], "indexed": ", ".join(r["indexed"]) or "-",
                           "unchanged": ", ".join(r["unchanged"]) or "-", "retired": ", ".join(r["retired"]) or "-",
                           "framework says": ", ".join(f"{k}={v}" for k, v in r["framework"].items())}
                          for r in docs["runs"]], hide_index=True, width="stretch")
            a, b = st.columns(2)
            for col, team, label in ((a, "it_ops", "Sync IT operations again"), (b, "compliance", "Sync compliance again")):
                if col.button(label, width="stretch"):
                    _, err = call("POST", f"/knowledge/sync/{team}", headers)
                    if err:
                        st.error(err)
                    else:
                        st.rerun()
            st.markdown("**In the index now**")
            st.dataframe(docs["index"], hide_index=True, width="stretch")
            st.markdown("**Search as an agent**")
            c1, c2 = st.columns([1, 3])
            as_reader = c1.selectbox("Reader", ["remediation", "reporting", "investigation"])
            question = c2.text_input("Question", value="How do I end every session for a compromised account?")
            if st.button("Search the index"):
                found, err = call("POST", "/knowledge/search", headers, json={"reader": as_reader, "question": question})
                if err:
                    st.error(err)
                elif not found["records"]:
                    st.info(f"Nothing that {as_reader} may read answers this.")
                else:
                    st.dataframe(found["records"], hide_index=True, width="stretch")
    with tabs[4]:
        for e in reversed(case["log"]):
            st.text(f"{time.strftime('%H:%M:%S', time.localtime(e['at']))}  {e['type']:14} "
                    + json.dumps(e["data"]))
