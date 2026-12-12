"""Aegis Chapter 7, analyst dashboard v3 with real LangGraph intake.

Shows checkpointed LangGraph intake and optional adapter-backed Chapter 6 SOC results.
No real SOC agent is fabricated by this UI.
"""
import json
import os

import requests
import streamlit as st

API = os.getenv('AEGIS_API_URL', 'http://127.0.0.1:8002')
# Screenshot mode for book figures: open the page with ?print=1. The layout matches the everyday UI;
# it hides Streamlit's Deploy button and menu and lets the graph labels fill their boxes.
PRINT = st.query_params.get("print") == "1"
# The graph keeps the same left-to-right layout as the everyday UI, so book figures match what readers see.
GRAPH_LAYOUT = "rankdir=LR; bgcolor=transparent; ranksep=0.3; nodesep=0.25; margin=0;"
NODE_PT, CLUSTER_PT = (24, 22) if PRINT else (15, 13)
NODE_MARGIN = '"0.16,0.07"' if PRINT else '"0.08,0.04"'
st.set_page_config(page_title='Aegis | Chapter 7', page_icon='🛡️', layout='wide')
if PRINT:
    # Streamlit sets graph text in CSS, which overrides Graphviz's fontsize; size it in graph units instead.
    st.markdown("<style>[data-testid=stAppDeployButton], [data-testid=stMainMenu] {display: none;} "
                f"[data-testid=stGraphVizChart] g.node text, [data-testid=stGraphVizChart] g.edge text {{font-size: {NODE_PT}px !important;}} "
                f"[data-testid=stGraphVizChart] g.cluster text {{font-size: {CLUSTER_PT}px !important;}}</style>",
                unsafe_allow_html=True)


EMPLOYEE_KEY = os.getenv('AEGIS_DEMO_EMPLOYEE_KEY', 'employee-demo-only')
ANALYST_KEY = os.getenv('AEGIS_DEMO_ANALYST_KEY', 'analyst-demo-only')


def request(method, path, role, timeout=12, **kwargs):
    """Call the demo API and give a readable message on connection failure."""
    key = EMPLOYEE_KEY if role == 'Employee' else ANALYST_KEY
    try:
        resp = requests.request(method, f'{API}{path}', headers={'X-Demo-Key': key}, timeout=timeout, **kwargs)
        if resp.ok:
            return resp.json(), None
        try:
            detail = resp.json().get('detail', resp.text)
        except ValueError:
            detail = resp.text
        return None, f'{resp.status_code}: {detail}'
    except requests.RequestException as exc:
        return None, f'Cannot contact FastAPI at {API}: {exc}'


def events_for(case_id, role):
    key = EMPLOYEE_KEY if role == 'Employee' else ANALYST_KEY
    try:
        r = requests.get(f'{API}/runs/{case_id}/events', headers={'X-Demo-Key': key}, timeout=12)
        r.raise_for_status()
        result = []
        current = {}
        for line in r.text.splitlines():
            if line.startswith('id: '):
                current['seq'] = line[4:]
            elif line.startswith('event: '):
                current['type'] = line[7:]
            elif line.startswith('data: '):
                current['payload'] = json.loads(line[6:])
                result.append(current)
                current = {}
        return result, None
    except (requests.RequestException, ValueError) as exc:
        return [], f'Cannot read workflow events: {exc}'


def status_label(s):
    return {
        'WAITING_FOR_EMPLOYEE': 'Waiting for employee',
        'AWAITING_ANALYST': 'Awaiting analyst review',
        'GRAPH_STARTING': 'Starting graph',
        'GRAPH_START_FAILED': 'Graph start failed',
        'RESUME_PENDING': 'Graph resume pending',
        'REVIEW_PENDING': 'Review resume pending',
        'ESCALATED': 'Escalated to incident response',
        'CLOSED': 'Closed as benign',
    }.get(s, s)


# ---------------------------------------------------------------- lab checklist
PROGRESS = __import__('pathlib').Path(__file__).resolve().parent.parent / 'lab_progress.json'
CHECKLIST = [
    ('sent', 'Submit a report as the employee'),
    ('saw_pause', 'As the analyst, see the graph paused at ask'),
    ('answered', "Answer Aegis's question as the employee"),
    ('saw_resume', 'As the analyst, see LangGraph resume from its checkpoint'),
    ('r15', "Try to close a case on the employee's word alone"),
    ('followed_up', 'Ask a follow-up and watch the graph pause at ask again'),
    ('forged', "Try to hand off an alert the authentication logs don't show"),
    ('handed_off', 'Hand the case to Triage and Investigation'),
    ('reviewed', 'Complete a review: escalate or close'),
    ('idp_alert', 'Raise an identity provider alert, then answer it as the employee'),
    ('replayed', 'Try to answer the same question twice'),
    ('trespassed', 'Try to open the analyst queue as the employee'),
]


def progress():
    try:
        return set(json.loads(PROGRESS.read_text()))
    except (OSError, ValueError):
        return set()


def mark(key):
    if key not in progress():
        PROGRESS.write_text(json.dumps(sorted(progress() | {key})))


def checklist():
    done = progress()
    queue, _ = request('GET', '/analyst/intakes', 'SOC analyst')   # lab scaffolding reads the queue to tick items
    cases = (queue or {}).get('cases', [])
    if any(c.get('source', 'report') == 'report' for c in cases):
        done.add('sent')
    if any(c['status'] in ('AWAITING_ANALYST', 'RESUME_PENDING', 'REVIEW_PENDING', 'ESCALATED', 'CLOSED')
           for c in cases):
        done.add('answered')
    if any(c['status'] in ('ESCALATED', 'CLOSED') for c in cases):
        done.add('reviewed')
    if any(c.get('source') == 'idp_alert' and c['status'] != 'WAITING_FOR_EMPLOYEE' for c in cases):
        done.add('idp_alert')
    with CHECKLIST_BOX.container():
        st.markdown(f"#### Lab checklist · {sum(k in done for k, _ in CHECKLIST)} of {len(CHECKLIST)}")
        for key, text in CHECKLIST:
            st.write(('✅ ' if key in done else '⬜ ') + text)


# ---------------------------------------------------------------- graph map
NAVY, TEAL, AMBER, GRAY = '#1F3A5F', '#4DB6A9', '#F2D27A', '#9AA5B1'
LOOK = {'done': f'style=filled fillcolor="{TEAL}" color="{TEAL}" fontcolor="{NAVY}"',
        'now': f'style="filled,bold" fillcolor="{AMBER}" color="{NAVY}" penwidth=2 fontcolor="{NAVY}"',
        'todo': f'style=filled fillcolor="white" color="{GRAY}" fontcolor="{GRAY}"',
        'off': f'style="filled,dashed" fillcolor="white" color="{GRAY}" fontcolor="{GRAY}"'}


def map_dot(rec, intake, soc_shape, soc_run, handlers):
    """Draw both graphs as LangGraph compiled them, lit by where this case is."""
    nxt, stage, found = intake.get('next', []), intake.get('stage'), intake.get('found')
    status = rec['status']
    finished = found and not nxt
    at_ask, at_review = 'ask' in nxt, 'analyst_review' in nxt
    follow_up = at_ask and stage == 'FOLLOW_UP'
    state = {'report': 'done', 'prepare': 'done' if found else 'todo',
             'ask': 'now' if at_ask or status == 'RESUME_PENDING' else ('done' if found else 'todo'),
             'record_claim': 'done' if at_review or finished or follow_up else 'todo',
             'analyst_review': 'now' if at_review or status == 'REVIEW_PENDING' else ('done' if finished or follow_up else 'todo'),
             'end': 'done' if finished else 'todo'}
    if at_ask and not follow_up:
        state['ask'] = 'now'
    origin = 'Identity provider\\nalert' if rec.get('source') == 'idp_alert' else 'Employee\\nreport'
    labels = {'report': origin, 'prepare': 'prepare', 'record_claim': 'record_claim',
              'ask': 'ask\\n' + ('follow-up, paused for the employee' if follow_up
                                 else 'paused for the employee' if at_ask
                                 else 'resume pending' if status == 'RESUME_PENDING' else ''),
              'analyst_review': 'analyst_review\\n' + ('paused for the analyst' if at_review
                                                       else 'resume pending' if status == 'REVIEW_PENDING' else ''),
              'end': {'ESCALATED': 'Escalated', 'CLOSED': 'Closed'}.get(stage, 'Review\\ncomplete')}
    triage = (soc_run or {}).get('triage') or {}
    inv = (soc_run or {}).get('investigation') or {}
    if not handlers and not soc_run:
        state['triage'] = state['investigation'] = 'off'
        labels['triage'], labels['investigation'] = 'triage\\nnot connected', 'investigation\\nnot connected'
    else:
        state['triage'] = 'done' if triage else 'todo'
        labels['triage'] = 'triage' + (f"\\n{triage['status']}" if triage else '')
        skipped = triage and triage.get('status') != 'NEEDS_INVESTIGATION'
        state['investigation'] = 'done' if inv else ('off' if skipped else 'todo')
        labels['investigation'] = 'investigation' + (f"\\n{inv['status']}" if inv else '\\nnot needed' if skipped else '')
    state['soc_done'] = 'done' if triage else ('off' if state['triage'] == 'off' else 'todo')
    labels['soc_done'] = 'Decisions\\nfor the review'
    node = lambda n: f'"{n}" [label="{labels[n]}" {LOOK[state[n]]}];'
    out = ['digraph aegis {', GRAPH_LAYOUT,
           'node [shape=box style=rounded fontname="Helvetica" fontsize=' + str(NODE_PT) + ' margin=' + NODE_MARGIN + '];',
           f'edge [fontsize={NODE_PT} color="{GRAY}"];', node('report'),
           'subgraph cluster_intake { label="Chapter 7 intake graph"; fontname="Helvetica"; fontsize=' + str(CLUSTER_PT) + '; '
           f'color="{NAVY}"; style=dashed;']
    out += [node(n) for n in intake.get('nodes', ['prepare', 'ask', 'record_claim', 'analyst_review'])]
    out += ['}', node('end'),
            'subgraph cluster_soc { label="Chapter 6 SOC graph (optional)"; fontname="Helvetica"; fontsize=' + str(CLUSTER_PT) + '; '
            f'color="{NAVY}"; style=dashed;']
    out += [node(n) for n in soc_shape.get('nodes', ['triage', 'investigation'])] + ['}', node('soc_done')]
    for src, dst, conditional in intake.get('edges', []):
        src, dst = ('report' if src == '__start__' else src), ('end' if dst == '__end__' else dst)
        label = ' label="follow-up"' if (src, dst) == ('analyst_review', 'ask') else ''
        out.append(f'"{src}" -> "{dst}"' + (f' [style=dashed{label}]' if conditional else '') + ';')
    for src, dst, conditional in soc_shape.get('edges', []):
        src, dst = ('analyst_review' if src == '__start__' else src), ('soc_done' if dst == '__end__' else dst)
        hand = ' label="hand off"' if src == 'analyst_review' else ''
        out.append(f'"{src}" -> "{dst}" [style=dashed{hand}];')
    out.append('"soc_done" -> "analyst_review" [style=dotted constraint=false];')
    out.append('}')
    return '\n'.join(out)


TOOL_TITLES = {
    'ip_lookup': 'IP reputation (threat intelligence feed)',
    'login_history': 'Sign-in history (identity provider log)',
    'get_user_context': 'User directory',
    'search_auth_logs': 'Authentication logs, last 30 days',
    'recall_incidents': 'Earlier incidents for this account or IP',
    'retrieve_playbook': 'Policy and playbook passages retrieved',
}


def show_evidence(item):
    """One tool result, shown the way an analyst would read it."""
    tool, content = item['tool'], item['content']
    rows = content.get('records')
    if tool == 'ip_lookup' and rows:
        st.dataframe([{k: r.get(k) for k in ('ip_address', 'reputation', 'risk_score', 'threat_category', 'last_seen')}
                      for r in rows], use_container_width=True, hide_index=True)
    elif tool == 'login_history' and rows:
        st.dataframe([{k: r.get(k) for k in ('timestamp', 'source_ip', 'outcome', 'mfa_result', 'device_id',
                                             'new_device', 'country_code')} for r in rows],
                     use_container_width=True, hide_index=True)
    elif tool == 'retrieve_playbook' and rows:
        for r in rows:
            st.markdown(f"**{r.get('chunk_id')}** · {r.get('collection', '')}")
            st.caption(r.get('text', ''))
    elif tool == 'search_auth_logs' and 'all' in content:
        shown = [('All sign-ins', content['all']), (f"From {content.get('from_alert_ip', {}).get('source_ip', 'the alert IP')}",
                                                     content.get('from_alert_ip', {}))]
        st.dataframe([{'Scope': name, 'Events': part.get('events'), 'Failed': part.get('failed'),
                       'Devices': ', '.join(part.get('devices', [])), 'Countries': ', '.join(part.get('countries', []))}
                      for name, part in shown], use_container_width=True, hide_index=True)
        st.caption(f"Last {content.get('days')} days for {content.get('user_id')}, across "
                   f"{', '.join(content.get('systems', []))}.")
    elif tool == 'get_user_context':
        st.dataframe([{'User': content.get('user_id'), 'Role': content.get('role'),
                       'Usual country': content.get('usual_country'),
                       'Registered devices': ', '.join(content.get('registered_devices', []))}],
                     use_container_width=True, hide_index=True)
    elif tool == 'recall_incidents' and rows is not None:
        st.dataframe([{'alert_id': r.get('alert_id'), 'decision': (r.get('decision') or {}).get('status'),
                       'risk': (r.get('decision') or {}).get('risk_level'), 'review_status': r.get('review_status')}
                      for r in rows], use_container_width=True, hide_index=True)
        st.caption('Past incidents are context only. Unreviewed ones are never cited as evidence.')
    else:
        st.json(content)
    st.caption(f"Evidence ID: {item['observation_id']}")


def show_decision(decision):
    with st.container(border=True):
        st.markdown(f"**{decision.get('agent', '').capitalize()}: {decision['status']}**, risk {decision['risk_level']}"
                    + (f" · model {decision['model']}" if decision.get('model') else ''))
        st.write(decision['reason'])
        if decision.get('claim'):
            st.caption(f"The employee's answer went in as a claim (user_initiated = {decision['claim']}), not as evidence.")
        if decision.get('plan'):
            st.markdown(f"Plan from `{decision.get('plan_source')}`: " + ' → '.join(
                ('✅ ' if s['done'] else '⬜ ') + f"{s['step_id']} {s['target']}" for s in decision['plan']))
        cited = [e for e in decision.get('evidence_ids', []) if '@' in e]
        if cited:
            st.caption('Cites ' + ', '.join(cited))
        for item in decision.get('evidence', []):
            with st.expander(TOOL_TITLES.get(item['tool'], item['tool'])):
                show_evidence(item)


TRUST = {'ip_lookup': ('External threat intelligence', 'Yes, as context'),
         'login_history': ('System of record (identity provider)', 'Yes'),
         'get_user_context': ('System of record (user directory)', 'Yes'),
         'search_auth_logs': ('System of record (authentication logs)', 'Yes'),
         'recall_incidents': ('Past decisions, unreviewed', 'No, context only'),
         'retrieve_playbook': ('Approved policy library', 'Yes, by section')}


def evidence_rows(case_id):
    """What Triage and Investigation actually read for this case, from the recorded run."""
    soc, _ = request('GET', f'/analyst/runs/{case_id}/soc', 'SOC analyst')
    run = (soc or {}).get('run') or {}
    seen = [item for key in ('triage', 'investigation') for item in (run.get(key) or {}).get('evidence', [])]
    if not seen:
        connected = (soc or {}).get('handlers_configured')
        return [{'Source': TOOL_TITLES[t], 'Available': 'Connected, not run yet' if connected else 'Not connected',
                 'Trust': TRUST[t][0], 'Citable incident evidence': TRUST[t][1]} for t in TRUST]
    return [{'Source': TOOL_TITLES.get(i['tool'], i['tool']), 'Available': f"Yes ({i['observation_id']})",
             'Trust': TRUST.get(i['tool'], ('', ''))[0], 'Citable incident evidence': TRUST.get(i['tool'], ('', ''))[1]}
            for i in seen]


def show_soc_run(run):
    if run['status'] == 'FAILED':
        st.error(f"The Chapter 6 graph failed, and nothing was invented in its place. {run.get('error') or ''}")
    for key in ('triage', 'investigation'):
        if run.get(key):
            show_decision(run[key])
    triage = run.get('triage') or {}
    if triage and triage.get('status') != 'NEEDS_INVESTIGATION' and not run.get('investigation'):
        st.caption(f"Triage decided {triage.get('status')}, so the graph skipped Investigation.")


def hand_off(case_id, rec):
    """Step 1: give the case to Chapter 6's Triage and Investigation, starting from the authentication logs."""
    soc, err = request('GET', f'/analyst/runs/{case_id}/soc', 'SOC analyst')
    if err:
        st.error(err)
        return
    if soc.get('run'):
        show_soc_run(soc['run'])
        return
    if not soc.get('handlers_configured'):
        st.caption('Chapter 6 Triage and Investigation are not connected, so this step is skipped. '
                   'See CHAPTER6_BRIDGE.md.')
        return
    if rec['status'] != 'AWAITING_ANALYST':
        st.caption('Available once the employee has answered.')
        return
    found, err = request('GET', f'/analyst/runs/{case_id}/soc/lookup', 'SOC analyst', timeout=200)
    if err:
        st.error(f'Could not read the authentication logs ({err}).')
        return
    if found.get('outcome') == 'SUCCESS':
        what = (f"signed in to {found.get('application') or 'an app'} at {found['attempt_at']} from {found['source_ip']} "
                f"({found['country']}, {'known' if found.get('device_known') else 'new'} device {found['device_id']}), "
                f"with MFA approved. The identity provider flagged it")
    else:
        what = (f"was sent an MFA prompt at {found['attempt_at']} from {found['source_ip']} "
                f"({found['country']}, device {found['device_id']}), and denied it")
    st.caption(f"From the authentication logs: {found['user_id']} {what}. "
               'Aegis builds the alert from these logs. Change the IP to see what happens.')
    with st.form(f'handoff-{case_id}'):
        left, right = st.columns(2)
        alert_id = left.text_input('Alert ID', value=found['alert_id'])
        ip = right.text_input('Source IP', value=found['source_ip'])
        confirm = st.checkbox("These fields come from the logs, not from the employee's answer")
        go = st.form_submit_button('Run Triage → Investigation', type='primary')
    if go:
        if not confirm:
            st.error('Confirm where the alert fields came from first.')
            return
        with st.spinner('Triage and Investigation are working. The first run waits for Aegis to finish loading.'):
            data, err = request('POST', f'/analyst/runs/{case_id}/soc/execute', 'SOC analyst', timeout=900, json={
                'alert_id': alert_id, 'user_id': rec['owner'], 'source_ip': ip, 'country': found['country'] or 'ZZ',
                'device_id': found['device_id'] or 'unknown', 'alert_type': 'suspicious_login',
                'event_time': found['attempt_at'].replace('Z', '+00:00')})
        if err:
            if err.startswith('422'):
                mark('forged')
            code, _, detail = err.partition(': ')
            st.error(f'Refused ({code}). {detail}')
        else:
            mark('handed_off')
            st.rerun()


def review_panel(case_id, rec):
    """The analyst completes the review. The API decides what's allowed."""
    st.markdown('#### Complete the review')
    status = rec['status']
    st.markdown('**Step 1 · Hand the case to Triage and Investigation**')
    hand_off(case_id, rec)
    st.markdown('**Step 2 · Decide**')
    if status in ('ESCALATED', 'CLOSED'):
        st.success(f"Review complete: **{status_label(status)}**. The intake graph has reached its end.")
        return
    if status == 'REVIEW_PENDING':
        st.warning('Your review was saved, but LangGraph has not confirmed the resume yet.')
        if st.button('Reconcile the review'):
            _, err = request('POST', f'/analyst/runs/{case_id}/reconcile', 'SOC analyst')
            st.error(err) if err else st.rerun()
        return
    if status != 'AWAITING_ANALYST':
        st.caption('The review opens once the employee has answered. The graph is paused at `ask` until then.')
        return
    st.caption("The graph is paused at `analyst_review`. Your decision resumes it. The employee's answer is an "
               'unverified claim, so closing a case needs your own verification.')
    decision = st.radio('Decision', ['Escalate to incident response', 'Close as benign',
                                     'Ask the employee a follow-up'], key=f'decision-{case_id}')
    body = {'version': rec['version'], 'note': ''}
    if decision.startswith('Escalate'):
        body['decision'] = 'escalate'
    elif decision.startswith('Close'):
        body['decision'] = 'close'
        body['verified_by_analyst'] = st.checkbox(
            'I verified this myself, for example by a call-back to the number on file', key=f'verified-{case_id}')
        st.caption('Leave it unchecked to see the API enforce R15.')
    else:
        body['decision'] = 'follow_up'
        questions, _ = request('GET', '/analyst/follow_ups', 'SOC analyst')
        body['follow_up_question'] = st.selectbox('Question', (questions or {}).get('questions', []),
                                                  key=f'follow-{case_id}')
    body['note'] = st.text_input('Note for the case record (optional)', max_chars=500, key=f'note-{case_id}')
    if st.button('Submit review', type='primary'):
        result, err = request('POST', f'/analyst/runs/{case_id}/review', 'SOC analyst', json=body)
        if err:
            if err.startswith('422') and 'R15' in err:
                mark('r15')
            code, _, detail = err.partition(': ')
            st.error(f'Refused ({code}). {detail}')
        else:
            mark('followed_up' if body['decision'] == 'follow_up' else 'reviewed')
            st.success('The graph resumed.' + (' It is paused at `ask` again, waiting for the employee.'
                                               if body['decision'] == 'follow_up' else ' The case is complete.'))
            st.rerun()


st.title('Aegis · Chapter 7')
st.caption('LangGraph intake + checkpoints • Chapter 6 SOC handlers run only when explicitly connected • synthetic data only')
view = st.sidebar.radio('View', ['Employee', 'SOC analyst'])
st.sidebar.caption('Demo roles only. Authentication and authorization must be implemented before deployment.')
CHECKLIST_BOX = st.sidebar.empty()   # filled now, and again at the end once this page has ticked anything
if st.sidebar.button('Reset checklist'):
    PROGRESS.unlink(missing_ok=True)
    st.rerun()
checklist()
if 'thread_id' not in st.session_state:
    st.session_state.thread_id = ''

if view == 'Employee':
    waiting, _ = request('GET', '/employee/questions', view)
    for item in (waiting or {}).get('open', []):
        if item['source'] == 'idp_alert' and item['id'] != st.session_state.thread_id:
            st.warning(f"**The security team has a question about a sign-in on your account** ({item['id']}).")
            if st.button(f"Answer it", key=f"open-{item['id']}"):
                st.session_state.thread_id = item['id']
                st.rerun()
    st.subheader('Report a sign-in concern')
    report = st.text_area('What happened?', value='I got a weird sign-in prompt.')
    if st.button('Submit report', type='primary'):
        data, err = request('POST', '/reports', view, json={'report': report})
        if err:
            st.error(err)
        else:
            st.session_state.thread_id = data['thread_id']
            st.success('Report received.')

    case_id = st.text_input('Thread ID', value=st.session_state.thread_id)
    if case_id:
        rec, err = request('GET', f'/runs/{case_id}', view)
        if err:
            st.warning(err)
        else:
            st.metric('Current status', status_label(rec['status']))
            if rec.get('source') == 'idp_alert':
                st.caption('You didn\'t report this. The identity provider flagged a sign-in on your account, '
                           'and Aegis needs one answer from you.')
            if rec.get('question_id'):
                st.write('**Aegis asks**')
                st.info(rec['question'])
                chosen = st.radio('Your response', ['Yes', 'No', 'Not sure'])
                if st.button('Send response', type='primary'):
                    sent = {'question_id': rec['question_id'], 'version': rec['version'], 'answer': chosen}
                    result, err = request('POST', f'/runs/{case_id}/answers', view, json=sent)
                    if err:
                        st.error(err)
                    else:
                        st.session_state.last_answer = (case_id, sent)
                        st.success('Response recorded. Analyst review is required.')
                        st.rerun()
            elif rec['status'] == 'RESUME_PENDING':
                st.warning('Your answer was saved, but LangGraph has not confirmed resumption. An analyst can retry it.')
            elif rec['status'] in ('AWAITING_ANALYST', 'REVIEW_PENDING'):
                st.info('Your response has been recorded and is awaiting analyst review.')
            elif rec['status'] == 'ESCALATED':
                st.info('The security team has taken this further. They will contact you if they need anything.')
            elif rec['status'] == 'CLOSED':
                st.success('The security team reviewed your report and closed it. Thank you for reporting it.')
            events, err = events_for(case_id, view)
            if err:
                st.warning(err)
            else:
                with st.expander('Your report activity'):
                    for ev in events:
                        st.write(f"#{ev['seq']} · {ev['type'].replace('_', ' ').title()}")

    with st.expander('Try to break it'):
        st.caption('This page holds no rules; the API does. Try two things an employee should not be able to do.')
        last = st.session_state.get('last_answer')
        if last:
            st.write(f'Send your answer to {last[0]} again, as if the request were replayed.')
            if st.button('Send the same answer again'):
                _, err = request('POST', f'/runs/{last[0]}/answers', view, json=last[1])
                if err:
                    mark('replayed')
                    code, _, detail = err.partition(': ')
                    st.success(f'Refused ({code}). {detail}. The API accepts one answer per question and version, '
                               'so a replayed or duplicate request changes nothing.')
                else:
                    st.warning('The API accepted it. That would be a bug.')
        else:
            st.caption('Answer a question first, then come back to replay it.')
        st.write("Open the analyst's queue of every case.")
        if st.button("Open the analyst queue"):
            response = requests.get(f'{API}/analyst/intakes', headers={'X-Demo-Key': EMPLOYEE_KEY}, timeout=12)
            if response.status_code in (401, 403):
                mark('trespassed')
                st.success(f"Refused ({response.status_code}). {response.json().get('detail')}. "
                           'The API checks the role on every request, whatever the page shows.')
            else:
                st.warning(f'The API answered {response.status_code}. That would be a bug.')

else:
    st.subheader('SOC analyst · Intake dashboard')
    info, info_error = request('GET', '/lab/info', view)
    if info_error:
        st.warning(info_error)
        info = {'chapter6_handlers_configured': False, 'workflow_engine': 'unknown'}
    aegis = info.get('aegis') or {}
    if aegis:
        state = {'ready': f"connected, {aegis.get('model')}, loaded in {aegis.get('seconds')} s",
                 'loading': 'loading, about ten seconds', 'failed': f"failed to load: {aegis.get('error')}"}.get(aegis.get('state'), aegis.get('state'))
        st.info(f"**Workflow:** {info['workflow_engine']} · **Chapter 6:** the Aegis runtime ({state}). Triage and "
                'Investigation read the authentication logs, the IP reputation feed, the user directory, past incidents, '
                'and the policy and playbook library. Employee answers are unverified claims.')
    else:
        st.info(f"**Workflow:** {info['workflow_engine']} · **Chapter 6 handlers:** {info.get('handler_type','NOT_CONFIGURED')}. Employee answers are unverified claims.")
    left, right = st.columns([1, 3])
    if left.button('Refresh dashboard'):
        st.rerun()
    if right.button('Simulate identity provider alert', help='The identity provider flags evt-00027: a successful '
                    'sign-in for userid122 from a new phone in Brazil. No one reports it.'):
        data, err = request('POST', '/analyst/idp_alerts', view, timeout=200, json={'event_id': 'evt-00027'})
        if err:
            code, _, detail = err.partition(': ')
            (st.info if code == '409' else st.error)(f'{detail}.' if code == '409' else f'Refused ({code}). {detail}')
        else:
            st.session_state.thread_id = data['thread_id']
            st.rerun()

    response, err = request('GET', '/analyst/intakes', view)
    if err:
        st.error(err)
        st.stop()
    cases = response['cases']
    total = len(cases)
    waiting = sum(c['status'] == 'WAITING_FOR_EMPLOYEE' for c in cases)
    review = sum(c['status'] == 'AWAITING_ANALYST' for c in cases)
    a, b, c = st.columns(3)
    a.metric('Intakes in queue', total)
    b.metric('Waiting for employee', waiting)
    c.metric('Awaiting analyst', review)
    st.caption('Counts reflect up to 100 most recent demo intakes, not enterprise SOC alert volume.')

    if not cases:
        st.info('No intakes yet. Use the Employee view to create a report, or simulate an identity provider alert.')
        st.stop()

    st.markdown('#### Intake queue')
    queue_rows = [
        {'Case': item['id'], 'Status': status_label(item['status']),
         'Source': 'Identity provider' if item.get('source') == 'idp_alert' else 'Employee report',
         'Account': item['owner'], 'Report or alert': item['report'][:90]}
        for item in cases
    ]
    st.dataframe(queue_rows, use_container_width=True, hide_index=True)
    ids = [c['id'] for c in cases]
    default = ids.index(st.session_state.thread_id) if st.session_state.thread_id in ids else 0
    case_id = st.selectbox('Inspect an intake', ids, index=default,
                           format_func=lambda t: f"{t} · {status_label(next(c['status'] for c in cases if c['id'] == t))}")
    rec, err = request('GET', f'/runs/{case_id}', view)
    if err:
        st.error(err)
        st.stop()
    events, err = events_for(case_id, view)
    if err:
        st.warning(err)
        events = []
    event_types = {ev['type'] for ev in events}
    st.markdown('#### Where the run is')
    if rec.get('mode') == 'langgraph':
        intake, _ = request('GET', f'/analyst/runs/{case_id}/graph', view)
        soc_shape, _ = request('GET', f'/analyst/runs/{case_id}/soc/graph', view)
        soc_now, _ = request('GET', f'/analyst/runs/{case_id}/soc', view)
        intake, soc_shape, soc_now = intake or {}, soc_shape or {}, soc_now or {}
        st.graphviz_chart(map_dot(rec, intake, soc_shape, soc_now.get('run'), soc_now.get('handlers_configured')))
        if 'ask' in intake.get('next', []):
            mark('saw_pause')
        if 'GRAPH_RESUMED' in event_types:
            mark('saw_resume')
        steps = len(intake.get('checkpoint_steps', []))
        where = ("It's paused at `ask`, waiting for the employee's answer." if 'ask' in intake.get('next', [])
                 else "It's paused at `analyst_review`, waiting for you." if 'analyst_review' in intake.get('next', [])
                 else 'The intake graph has reached its end.' if intake.get('found') else '')
        st.caption(f"LangGraph reports next = {intake.get('next') or 'END'} and {steps} checkpoints saved for this case. "
                   f"{where} Teal is done, amber is now, white is still to come, dashed is not connected.")
        review_panel(case_id, rec)
    else:
        st.caption('This case was created before LangGraph was enabled, so it has no graph to show.')
    st.markdown('#### Selected case')
    tab1, tab2, tab3, tab4 = st.tabs(['Overview', 'Workflow progress', 'Evidence & audit', 'LangGraph & SOC'])

    with tab1:
        left, right = st.columns([2, 1])
        with left:
            st.markdown('**Identity provider alert**' if rec.get('source') == 'idp_alert' else '**Employee report**')
            st.write(rec['report'])
            st.markdown('**Employee response**')
            if rec.get('answer'):
                st.write(f"{rec['answer']} — *unverified employee claim*")
                st.warning('No risk reduction or incident closure is authorized from this response alone.')
            else:
                st.caption('No response received yet.')
        with right:
            st.metric('Status', status_label(rec['status']))
            st.write('**Case ID:**', rec['id'])
            st.write('**Reporting account:**', rec['owner'])
            st.write('**Record version:**', rec['version'])
            soc0, _ = request('GET', f'/analyst/runs/{case_id}/soc', view)
            decision0 = (soc0 or {}).get('run') or {}
            st.write('**Triage decision:**', (decision0.get('triage') or {}).get('status','Not run'))
            st.write('**Risk level:**', (decision0.get('triage') or {}).get('risk_level','Not assessed'))

    with tab2:
        st.markdown('**Intake workflow milestones**')
        milestones = [
            ('Alert received' if rec.get('source') == 'idp_alert' else 'Report captured', 'INTAKE_CREATED' in event_types),
            ('Clarification requested', 'QUESTION_REQUESTED' in event_types),
            ('Answer recorded', 'ANSWER_RECORDED' in event_types),
            ('LangGraph resumed', 'GRAPH_RESUMED' in event_types if rec.get('mode') == 'langgraph' else rec['status'] == 'AWAITING_ANALYST'),
        ]
        completed = sum(ok for _, ok in milestones)
        st.progress(completed / len(milestones), text=f'{completed} of {len(milestones)} intake milestones completed')
        for label, done in milestones:
            st.write(('✅' if done else '◯') + ' ' + label)
        if rec.get('question'):
            st.info(f"**Open question:** {rec['question']}")
        if rec['status'] == 'AWAITING_ANALYST':
            st.warning('A human review is still required. Employee answers do not reduce risk or close an alert.')
        if rec['status'] == 'RESUME_PENDING':
            st.warning('Checkpoint resumption is pending. You may retry once the graph service is healthy.')
            if st.button('Reconcile LangGraph resume'):
                outcome, err = request('POST', f'/analyst/runs/{case_id}/reconcile', view)
                if err: st.error(err)
                else: st.success('Resume confirmed.'); st.rerun()
        st.caption('This progress display reflects recorded events only; it does not execute additional steps.')

    with tab3:
        st.markdown('**Evidence inventory**')
        st.dataframe([
            {'Source': 'Identity provider alert', 'Available': 'Yes', 'Trust': 'System record', 'Citable incident evidence': 'Not yet'}
            if rec.get('source') == 'idp_alert' else
            {'Source': 'Employee report', 'Available': 'Yes', 'Trust': 'Unverified self-report', 'Citable incident evidence': 'Not yet'},
            {'Source': 'Employee answer', 'Available': 'Yes' if rec.get('answer') else 'No', 'Trust': 'Unverified claim', 'Citable incident evidence': 'Not yet'},
        ] + evidence_rows(case_id), use_container_width=True, hide_index=True)
        st.markdown('**Recorded workflow events**')
        for ev in events:
            with st.expander(f"#{ev['seq']} · {ev['type']}", expanded=False):
                st.json(ev['payload'])
        if not events:
            st.caption('No events found.')
        st.caption('Event sequence is available; this starter does not yet store event timestamps.')

    with tab4:
        st.markdown('**Actual LangGraph execution**')
        if rec.get('mode') != 'langgraph':
            st.info('This case was created before LangGraph was enabled. Create a new employee report to test a checkpointed interrupt.')
        else:
            graph_rec, graph_err = request('GET', f'/analyst/runs/{case_id}/graph', view)
            if graph_err:
                st.error(graph_err)
            elif graph_rec.get('found'):
                st.write('**Stage:**', graph_rec.get('stage'))
                st.write('**Next node:**', ', '.join(graph_rec.get('next',[])) or 'END')
                st.markdown('**Checkpoint history (newest first)**')
                st.dataframe(graph_rec.get('checkpoint_steps',[]), use_container_width=True, hide_index=True)
            else:
                st.info('No LangGraph checkpoint found for this case.')
        st.divider()
        st.markdown('**Chapter 6 Triage → Investigation route**')
        soc_rec, soc_err = request('GET', f'/analyst/runs/{case_id}/soc', view)
        if soc_err:
            st.error(soc_err)
        else:
            previous = soc_rec.get('run')
            if previous:
                st.write('**SOC graph status:**', previous['status'])
                show_soc_run(previous)
                with st.expander('Raw handler output'):
                    st.json({'triage': previous.get('triage'), 'investigation': previous.get('investigation')})
                soc_steps, soc_steps_err = request('GET', f'/analyst/runs/{case_id}/soc/graph', view)
                if not soc_steps_err and soc_steps.get('found'):
                    st.markdown('**SOC graph checkpoint history**')
                    st.dataframe(soc_steps['checkpoint_steps'], use_container_width=True, hide_index=True)
            elif not soc_rec.get('handlers_configured'):
                st.warning('Chapter 6 handlers are not connected. The graph will not invent a SOC decision. See CHAPTER6_BRIDGE.md in the ZIP to attach your own validated harness functions.')
            else:
                st.caption('Not run yet. Hand the case off under **Complete the review**, above.')
        st.caption('Graph pause/resume and routing are real LangGraph operations. Actual SOC evidence, tools, model calls and citations depend on the configured Chapter 6 handlers. SSE endpoint returns an event-history snapshot, not continuous live streaming.')

checklist()   # redraw, so anything this page just ticked shows at once
