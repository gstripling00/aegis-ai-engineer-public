"""Connects the app's Chapter 6 graph to the real Aegis: Triage, Investigation, their tools, and their data.

The app's graph (app/workflow.py) calls these two functions through app/bridge.py:

    AEGIS_TRIAGE_HANDLER=aegis_ch6_adapter:triage
    AEGIS_INVESTIGATION_HANDLER=aegis_ch6_adapter:investigate

Nothing here decides anything. It loads Aegis as it stands at the end of Chapter 7 (aegis_runtime.py,
pinned by its hash) and runs it on the lab's files: the authentication logs, the IP reputation feed, the
user directory, the policy and playbook library, the incident history, and the governed instructions and
skills. Aegis's own harness validates every tool call, every decision, every citation, and R15.

Three rules this adapter adds at the boundary:
  1. The alert comes from the authentication logs: the latest denied sign-in an employee reported, or the
     exact sign-in an identity provider alert names. The analyst's form is checked against them, never trusted.
  2. The employee's answer goes in as a claim (source "user"), which R15 never lets close a case on its own.
  3. CLOSE or LOW reaches the app only with the harness's own corroboration check behind it.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import os
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

HERE = Path(__file__).resolve().parent
RUNTIME = HERE / 'aegis_runtime.py'
LAB = HERE.parent                                   # a clone of the repo: Chapter Lab Notebooks/
CLAIMS = {'Yes': 'yes', 'No': 'no', 'Not sure': 'not_sure'}   # the app's choices, as Aegis's slot values
SHOWN = {'ip_lookup', 'login_history', 'get_user_context', 'search_auth_logs', 'recall_incidents', 'retrieve_playbook'}

# Aegis keeps its stores in SQLite connections, which belong to the thread that opened them. One worker
# thread loads Aegis and runs every call into it, which also means one SOC run at a time.
_WORKER = ThreadPoolExecutor(max_workers=1, thread_name_prefix='aegis')
_A: dict = {}
_STATUS = {'state': 'not_loaded', 'error': None, 'model': None, 'seconds': None}
_LOADING = None


def _load():
    _STATUS['state'] = 'loading'
    started = time.time()
    expected = (HERE / 'aegis_runtime.sha256').read_text().split()[0]
    code = RUNTIME.read_text(encoding='utf-8')
    if hashlib.sha256(code.encode('utf-8')).hexdigest() != expected:
        raise RuntimeError('aegis_runtime.py does not match its pinned hash')
    # In a clone of the repo, read the lab's own data and config. In Colab, Aegis reads them from where the
    # notebook does: AEGIS_EVIDENCE_URL and AEGIS_CONFIG_URL if you set them, otherwise the repository.
    if (LAB / 'data').is_dir() and (LAB / 'config').is_dir():
        os.environ.setdefault('AEGIS_EVIDENCE_URL', (LAB / 'data').as_uri())
        os.environ.setdefault('AEGIS_CONFIG_URL', (LAB / 'config').as_uri())
    db = HERE / 'aegis_lab.db'
    os.environ['AEGIS_LAB_DB'] = str(db)
    for suffix in ('', '-wal', '-shm'):                     # each start begins with a fresh incident store
        Path(str(db) + suffix).unlink(missing_ok=True)
    if os.getenv('AEGIS_ADAPTER_MODEL', 'scripted') != 'gemma':
        # The scripted model: Aegis finds no model server and uses its deterministic stand-in for Gemma.
        os.environ['OLLAMA_HOST'] = os.environ['OLLAMA_URL'] = 'http://127.0.0.1:9'
    _A.update({'display': lambda *args, **kwargs: None, '__name__': 'aegis_runtime'})
    with contextlib.redirect_stdout(io.StringIO()):         # the chapter demos print; the API log stays readable
        exec(compile(code, str(RUNTIME), 'exec', dont_inherit=True), _A)
    _STATUS.update(state='ready', model=type(_A['local_model']).__name__, seconds=round(time.time() - started, 1))


def warm():
    """Start loading Aegis in the background. Safe to call more than once."""
    global _LOADING
    if _LOADING is None:
        _LOADING = _WORKER.submit(_load)
        _LOADING.add_done_callback(lambda f: f.exception() and _STATUS.update(state='failed', error=str(f.exception())))
    return _LOADING


def status() -> dict:
    return dict(_STATUS)


def _run(fn, *args):
    warm().result(timeout=180)                              # raises if Aegis failed to load
    return _WORKER.submit(fn, *args).result(timeout=900)


# ---------------------------------------------------------------- what the systems say
def _row(row):
    """One sign-in from the identity provider's log, in the shape the app and Triage use."""
    return {'event_id': row.get('event_id', ''), 'user_id': row.get('user_id', ''),
            'source_ip': row['source_ip'], 'attempt_at': row['timestamp'],
            'device_known': row.get('new_device') == 'false', 'device_id': row.get('device_id', ''),
            'country': row.get('country_code', ''), 'outcome': row.get('outcome', ''),
            'mfa_result': row.get('mfa_result', ''), 'application': row.get('application', '')}


def _signin(user_id):
    """The latest denied MFA sign-in for this user, from the identity provider's log."""
    event = _A['idp_latest_mfa_denial'](user_id, before=int(time.time()))
    if event is None:
        return None
    rows = _A['fetch_csv']('login_history.csv', set(_A['LOGIN_FIELDS']) | {'user_id'})
    row = next((r for r in rows if r['user_id'] == user_id and r['timestamp'] == event['attempt_at']), None)
    return {**event, **(_row(row) if row else {'device_id': '', 'country': ''})}


def _event(event_id):
    """The one sign-in an identity provider alert names, from the same log. None if the log has no such event."""
    rows = _A['fetch_csv']('login_history.csv', set(_A['LOGIN_FIELDS']) | {'user_id', 'event_id'})
    row = next((r for r in rows if r.get('event_id') == event_id), None)
    return _row(row) if row else None


def lookup(user_id: str):
    """What the authentication logs show, so the analyst's form starts from the system's record."""
    return _run(_signin, user_id)


def lookup_event(event_id: str):
    """The sign-in an identity provider alert is about, read from the authentication logs."""
    return _run(_event, event_id)


def _case_event(alert, case_id):
    """The sign-in this case is about: the alert's own event, or the latest denial the employee reported."""
    from app import store
    record = store.case(case_id) if case_id else None
    if record and record.get('event_id'):
        event = _event(record['event_id'])
        if event is None:
            raise ValueError(f"The authentication logs show no event {record['event_id']}")
        if event['user_id'] != alert['user_id']:
            raise ValueError(f"Event {record['event_id']} is not a sign-in by {alert['user_id']}")
        return event
    event = _signin(alert['user_id'])
    if event is None:
        raise ValueError(f"The authentication logs show no denied sign-in for {alert['user_id']}")
    return event


def _evidence(observations):
    """The tool results behind a decision, trimmed for display. Raw text from the model is never included."""
    shown = []
    for o in observations:
        if o.tool not in SHOWN:
            continue
        content = dict(o.content)
        for key, value in content.items():
            if isinstance(value, list):
                content[key] = value[:10]
        shown.append({'observation_id': o.observation_id, 'tool': o.tool, 'content': content})
    return shown


# ---------------------------------------------------------------- Triage
def triage(alert: dict, case_id: str | None = None):
    return _run(_triage, alert, case_id)


def _triage(alert, case_id):
    event = _case_event(alert, case_id)
    if alert['source_ip'] != event['source_ip']:
        raise ValueError(f"The authentication logs show {event['source_ip']}, not {alert['source_ip']}")
    if _A['load_incident'](_A['DB'], alert['alert_id'], _A['reader'])[0] is not None:
        raise ValueError(f"Alert {alert['alert_id']} already has an incident record")
    values = {name: {'value': str(event[name]), 'source': 'system'}
              for name in ('source_ip', 'attempt_at', 'device_known')}
    if case_id:                                             # the employee's answer, as a claim
        from app import store
        claim = CLAIMS.get((store.case(case_id) or {}).get('answer'))
        if claim:
            values['user_initiated'] = {'value': claim, 'source': 'user'}
    succeeded = event.get('outcome') == 'SUCCESS'          # a denied prompt, or a sign-in that got through
    aegis_alert = _A['Alert'](alert_id=alert['alert_id'], user_id=alert['user_id'], source_ip=event['source_ip'],
                              failed_attempts=0 if succeeded else 1, successful_attempts=1 if succeeded else 0,
                              device_known=event['device_known'])
    result = _A['run_triage_with_intake'](aegis_alert, values)
    if result.decision is None:
        raise RuntimeError(f'Triage produced no accepted decision ({result.outcome})')
    record, _ = _A['load_incident'](_A['DB'], aegis_alert.alert_id, _A['reader'])
    shown = _evidence(record.observations)
    decision = {**result.decision.model_dump(), 'agent': 'triage', 'model': _STATUS['model'],
                'claim': values.get('user_initiated', {}).get('value'), 'evidence': shown}
    out = {'decision': decision}
    if result.decision.status == 'CLOSE' or result.decision.risk_level == 'LOW':
        reputation = next((r.get('reputation') for o in shown if o['tool'] == 'ip_lookup'
                           for r in o['content'].get('records', [])), None)
        out['_harness_verified_legitimacy'] = _A['corroborated'](values, reputation)
    return out


# ---------------------------------------------------------------- Investigation
def investigate(case_id: str, alert: dict, triage_decision: dict):
    return _run(_investigate, alert['alert_id'])


def _investigate(alert_id):
    record, _ = _A['load_incident'](_A['DB'], alert_id, _A['reader'])
    if record is None or record.stages.get('triage') is None or record.stages['triage'].decision is None:
        raise RuntimeError('No accepted Triage decision on record for this alert')
    handoff = record.stages['triage'].decision                # from the incident record, not from the caller
    if handoff.status != 'NEEDS_INVESTIGATION':
        raise RuntimeError('Triage did not ask for Investigation')
    observations = [o.model_copy(deep=True) for o in record.observations if o.tool in {'ip_lookup', 'login_history'}]
    observations.append(_A['Observation'](observation_id='handoff-' + uuid4().hex, tool='triage_handoff',
                                          content=handoff.model_dump()))
    state = _A['State'](record.alert.model_copy(deep=True), 'investigation', observations)
    plan = _A['validate_plan'](_A['PLAN'], _A['PLAN'])
    ran = []
    original = _A['execute_tool']

    def traced(name, *args, **kwargs):                        # keep each step's result for the analyst
        observation = original(name, *args, **kwargs)
        ran.append(observation)
        return observation

    _A['execute_tool'] = traced
    try:
        result = _A['run_plan'](state, plan, _A['local_model'], _A['INVESTIGATION_INSTRUCTIONS'],
                                _A['INVESTIGATION_TOOLS'])
    finally:
        _A['execute_tool'] = original
    if result.decision is None:
        raise RuntimeError(f'Investigation produced no accepted decision ({result.outcome})')
    done = {o.tool for o in ran}
    steps = [{'step_id': s.step_id, 'target': s.target, 'depends_on': list(s.depends_on),
              'done': s.target in done or (s.kind == 'decide')} for s in plan.steps]
    decision = {**result.decision.model_dump(), 'agent': 'investigation', 'model': _STATUS['model'],
                'plan_source': plan.source, 'plan': steps,
                'revisions': [e for e in result.events if e.get('type') == 'PLAN_REVISED'],
                'evidence': _evidence(ran)}
    out = {'decision': decision}
    if result.decision.status == 'CLOSE' or result.decision.risk_level == 'LOW':
        values = next((o.content for o in record.observations if o.tool == 'intake'), {})
        reputation = next((r.get('reputation') for o in record.observations if o.tool == 'ip_lookup'
                           for r in o.content.get('records', [])), None)
        verified = values.get('verified_by_analyst', {}).get('value') == 'confirmed'
        out['_harness_verified_legitimacy'] = verified or _A['corroborated'](values, reputation)
    return out
