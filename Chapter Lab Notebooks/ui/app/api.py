"""Aegis Chapter 7 prototype API: LangGraph-backed intake plus optional Chapter 6 adapter.

DEMO ONLY. Header keys are not real identity, and the SSE endpoint currently returns
history, not a continuously running event subscription. Do not publish publicly.
"""
from __future__ import annotations
import json
import os
from datetime import datetime
from ipaddress import ip_address
from typing import Literal
from contextlib import asynccontextmanager
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, ConfigDict, field_validator
from . import store, bridge

def handler_module():
    """The module that holds the configured Chapter 6 handlers, if it can be imported."""
    if not bridge.available():
        return None
    import importlib
    try:
        return importlib.import_module(os.getenv('AEGIS_TRIAGE_HANDLER').split(':', 1)[0])
    except ImportError:
        return None


@asynccontextmanager
async def lifespan(_app):
    module = handler_module()
    if module is not None and hasattr(module, 'warm'):
        module.warm()          # load Aegis in the background, so the first SOC run doesn't wait for it
    yield


app = FastAPI(title='Aegis Chapter 7 · LangGraph integration lab', lifespan=lifespan)
EMPLOYEE_KEY = os.getenv('AEGIS_DEMO_EMPLOYEE_KEY','employee-demo-only')
ANALYST_KEY = os.getenv('AEGIS_DEMO_ANALYST_KEY','analyst-demo-only')
ENGINE = os.getenv('AEGIS_WORKFLOW_ENGINE','langgraph').lower()


class Report(BaseModel):
    report: str = Field(min_length=5, max_length=1000)


class IdpAlert(BaseModel):
    """What an identity provider sends: which sign-in it flagged. Everything else comes from the logs."""
    model_config = ConfigDict(extra='forbid')
    event_id: str = Field(pattern=r'^evt-[0-9]{3,8}$')


class Answer(BaseModel):
    question_id: str
    answer: Literal['Yes', 'No', 'Not sure']
    version: int = Field(ge=1)


class Review(BaseModel):
    decision: Literal['escalate', 'close', 'follow_up']
    version: int = Field(ge=1)
    note: str = Field(default='', max_length=500)
    verified_by_analyst: bool = False
    follow_up_question: str | None = None


class VerifiedAlert(BaseModel):
    """Lab handoff envelope. Adapt it to the full Chapter 6 Alert contract in your wrapper."""
    model_config = ConfigDict(extra='forbid')
    alert_id: str = Field(pattern=r'^ALT-[A-Za-z0-9-]+$')
    user_id: str = Field(min_length=3)
    source_ip: str
    event_time: datetime
    alert_type: Literal['suspicious_login'] = 'suspicious_login'
    device_id: str = Field(min_length=1)
    country: str = Field(min_length=2)

    @field_validator('source_ip')
    @classmethod
    def validate_ip(cls, value):
        ip_address(value)
        return value

    @field_validator('event_time')
    @classmethod
    def requires_timezone(cls, value):
        if value.utcoffset() is None:
            raise ValueError('event_time must include a UTC offset')
        return value


def actor(key):
    if key == EMPLOYEE_KEY:
        return 'employee', 'userid122'
    if key == ANALYST_KEY:
        return 'analyst', 'soc-analyst'
    raise HTTPException(401, 'Invalid demo key')


def view(record, key):
    role, identity = actor(key)
    if role == 'employee' and record['owner'] != identity:
        raise HTTPException(403, 'Not your intake')
    return role


def workflow():
    try:
        from .workflow import service
        return service()
    except ImportError as exc:
        raise HTTPException(503, f'LangGraph not installed: {exc.__class__.__name__}') from exc


@app.get('/lab/info')
def lab_info(x_demo_key: str = Header(default='')):
    actor(x_demo_key)
    module = handler_module()
    aegis = module.status() if module is not None and hasattr(module, 'status') else None
    return {'workflow_engine': ENGINE, 'chapter6_handlers_configured': bridge.available(),
            'aegis': aegis,
            'model_connected': 'not_verified_by_ui',
            'handler_type': 'AEGIS_RUNTIME' if aegis is not None else 'TEST_FIXTURE' if 'tests.fixture_handlers' in (os.getenv('AEGIS_TRIAGE_HANDLER','') + os.getenv('AEGIS_INVESTIGATION_HANDLER','')) else 'USER_CONFIGURED' if bridge.available() else 'NOT_CONFIGURED',
            'authentication': 'DEMO ONLY',
            'event_stream': 'SSE history snapshot; refresh to see new events'}


@app.post('/reports')
def submit(payload: Report, x_demo_key: str = Header(default='')):
    role, identity = actor(x_demo_key)
    if role != 'employee':
        raise HTTPException(403, 'Employee endpoint')
    mode = 'langgraph' if ENGINE == 'langgraph' else 'legacy'
    if mode == 'langgraph':
        engine = workflow()  # Fail before creating a case if dependencies are absent.
    case_id = store.create_case(identity, payload.report, mode=mode)
    if mode == 'langgraph':
        try:
            engine.begin(store.case(case_id))
            store.mark_graph_started(case_id)
        except Exception as exc:
            store.mark_graph_start_failed(case_id)
            raise HTTPException(503, 'Graph initialization failed; see API logs') from exc
    return {'thread_id':case_id, 'status':'WAITING_FOR_EMPLOYEE','engine':mode}


@app.post('/analyst/idp_alerts')
def raise_idp_alert(payload: IdpAlert, x_demo_key: str = Header(default='')):
    """Stands in for the identity provider's webhook: open a case from a flagged sign-in, with no report.

    The alert names an event; the case is built from the authentication logs, so the employee's first
    question is whether that sign-in was theirs. In production the identity provider authenticates the
    webhook itself; in this lab only the analyst may raise one."""
    role, _ = actor(x_demo_key)
    if role != 'analyst': raise HTTPException(403, 'Analyst-only endpoint')
    module = handler_module()
    if module is None or not hasattr(module, 'lookup_event'):
        raise HTTPException(503, 'No connected harness can read the authentication logs')
    try:
        event = module.lookup_event(payload.event_id)
    except Exception as exc:
        raise HTTPException(503, f'Could not read the authentication logs: {exc}') from exc
    if not event:
        raise HTTPException(404, f'The authentication logs show no event {payload.event_id}')
    case_id = 'IDP-' + payload.event_id.split('-', 1)[1]
    if store.case(case_id):
        raise HTTPException(409, f'Alert {case_id} has already been raised')
    outcome = {'SUCCESS': 'successful', 'FAILURE': 'failed'}.get(event['outcome'], event['outcome'].lower())
    summary = (f"Identity provider alert: {outcome} sign-in to {event['application'] or 'an app'} "
               f"at {event['attempt_at']} from {event['source_ip']} ({event['country']}, "
               f"{'known' if event['device_known'] else 'new'} device {event['device_id']}), MFA {event['mfa_result'].lower()}.")
    question = f"Did you start a sign-in at {event['attempt_at']}?"    # the user_initiated slot's reviewed template
    mode = 'langgraph' if ENGINE == 'langgraph' else 'legacy'
    if mode == 'langgraph':
        engine = workflow()
    store.create_case(event['user_id'], summary, mode=mode, source='idp_alert', event_id=payload.event_id,
                      case_id=case_id, question=question)
    if mode == 'langgraph':
        try:
            engine.begin(store.case(case_id))
            store.mark_graph_started(case_id)
        except Exception as exc:
            store.mark_graph_start_failed(case_id)
            raise HTTPException(503, 'Graph initialization failed; see API logs') from exc
    return {'thread_id': case_id, 'alert_id': f'ALT-{case_id}', 'status': 'WAITING_FOR_EMPLOYEE', 'engine': mode}


@app.get('/employee/questions')
def employee_questions(x_demo_key: str = Header(default='')):
    """Open questions for the signed-in employee, including ones about alerts they didn't report."""
    role, identity = actor(x_demo_key)
    if role != 'employee': raise HTTPException(403, 'Employee endpoint')
    return {'open': store.open_questions(identity)}


@app.get('/analyst/intakes')
def analyst_queue(x_demo_key: str = Header(default='')):
    role, _ = actor(x_demo_key)
    if role != 'analyst': raise HTTPException(403, 'Analyst-only endpoint')
    return {'cases': store.list_cases()}


@app.get('/runs/{thread_id}')
def status(thread_id: str, x_demo_key: str = Header(default='')):
    record = store.case(thread_id)
    if not record: raise HTTPException(404, 'Unknown run')
    role = view(record, x_demo_key)
    if role == 'employee':
        return {k:record[k] for k in ('id','report','status','question_id','question','version','source')}
    return record


@app.post('/runs/{thread_id}/answers')
def answer(thread_id: str, payload: Answer, x_demo_key: str = Header(default='')):
    role, identity = actor(x_demo_key)
    if role != 'employee': raise HTTPException(403, 'Not assigned to answer')
    record = store.case(thread_id)
    if not record: raise HTTPException(404, 'Unknown run')
    if record['owner'] != identity: raise HTTPException(403, 'Wrong recipient')
    if record['mode'] == 'legacy':
        result = store.answer_case(thread_id, identity, payload.question_id, payload.answer, payload.version)
        if result != 'ok': raise HTTPException(409, 'Question already answered, expired or superseded')
    else:
        engine = workflow()
        result = store.reserve_graph_answer(thread_id, identity, payload.question_id, payload.answer, payload.version)
        if result != 'ok': raise HTTPException(409, 'Question already answered, expired or superseded')
        try:
            engine.resume(store.case(thread_id))
            store.finish_graph_resume(thread_id)
        except Exception as exc:
            # State remains RESUME_PENDING: authorized analyst can retry safely.
            raise HTTPException(503, 'Answer saved; LangGraph resume pending. Analyst can reconcile.') from exc
    return {'status':'AWAITING_ANALYST', 'note':'Claim recorded; no risk reduction or closure'}


@app.post('/analyst/runs/{thread_id}/review')
def review(thread_id: str, payload: Review, x_demo_key: str = Header(default='')):
    """The analyst completes the review: escalate, close, or ask the employee a follow-up."""
    role, _ = actor(x_demo_key)
    if role != 'analyst': raise HTTPException(403, 'Analyst-only endpoint')
    rec = store.case(thread_id)
    if not rec: raise HTTPException(404, 'Unknown run')
    if rec['mode'] != 'langgraph' or rec['status'] != 'AWAITING_ANALYST':
        raise HTTPException(409, 'This case is not waiting for an analyst review')
    if payload.decision == 'close' and not payload.verified_by_analyst:
        raise HTTPException(422, "R15: an employee's answer is a claim. Closing needs your own verification, "
                                 'such as a call-back to the number on file.')
    if payload.decision == 'follow_up' and payload.follow_up_question not in store.FOLLOW_UPS:
        raise HTTPException(422, 'Choose one of the approved follow-up questions')
    result, decision = store.reserve_review(thread_id, payload.version, payload.decision, payload.note,
                                            payload.verified_by_analyst, payload.follow_up_question)
    if result != 'ok': raise HTTPException(409, 'Review already submitted, or the case changed. Refresh and try again.')
    try:
        outcome = workflow().review(store.case(thread_id), decision)
        store.finish_review(thread_id)
    except Exception as exc:
        # State remains REVIEW_PENDING: the analyst can retry safely with Reconcile.
        raise HTTPException(503, 'Review saved; LangGraph resume pending. Use Reconcile to retry.') from exc
    return {'status': store.case(thread_id)['status'], 'stage': outcome['stage']}


@app.get('/analyst/follow_ups')
def follow_ups(x_demo_key: str = Header(default='')):
    role, _ = actor(x_demo_key)
    if role != 'analyst': raise HTTPException(403, 'Analyst-only endpoint')
    return {'questions': store.FOLLOW_UPS}


@app.post('/analyst/runs/{thread_id}/reconcile')
def reconcile(thread_id: str, x_demo_key: str = Header(default='')):
    role, _ = actor(x_demo_key)
    if role != 'analyst': raise HTTPException(403, 'Analyst-only endpoint')
    rec = store.case(thread_id)
    if not rec: raise HTTPException(404, 'Unknown run')
    if rec['mode'] != 'langgraph' or rec['status'] not in ('RESUME_PENDING', 'REVIEW_PENDING'):
        raise HTTPException(409, 'No pending graph resume')
    try:
        if rec['status'] == 'RESUME_PENDING':
            workflow().resume(rec)
            store.finish_graph_resume(thread_id)
        else:
            workflow().review(rec, json.loads(rec['pending_review']))
            store.finish_review(thread_id)
    except Exception as exc:
        raise HTTPException(503, 'Resume failed; inspect API logs') from exc
    return {'status': store.case(thread_id)['status']}


@app.get('/analyst/runs/{thread_id}/graph')
def graph_details(thread_id: str, x_demo_key: str = Header(default='')):
    role, _ = actor(x_demo_key)
    if role != 'analyst': raise HTTPException(403, 'Analyst-only endpoint')
    rec = store.case(thread_id)
    if not rec: raise HTTPException(404, 'Unknown run')
    if rec['mode'] != 'langgraph':
        return {'mode':'legacy', 'found':False, 'message':'Pre-LangGraph case'}
    return workflow().details(thread_id)


@app.get('/analyst/runs/{thread_id}/soc')
def soc_status(thread_id: str, x_demo_key: str = Header(default='')):
    role, _ = actor(x_demo_key)
    if role != 'analyst': raise HTTPException(403, 'Analyst-only endpoint')
    if not store.case(thread_id): raise HTTPException(404, 'Unknown run')
    return {'run': store.soc_run(thread_id), 'handlers_configured':bridge.available()}


@app.get('/analyst/runs/{thread_id}/soc/graph')
def soc_graph_details(thread_id: str, x_demo_key: str = Header(default='')):
    role, _ = actor(x_demo_key)
    if role != 'analyst': raise HTTPException(403, 'Analyst-only endpoint')
    if not store.case(thread_id): raise HTTPException(404, 'Unknown run')
    return workflow().details(thread_id, soc=True)


@app.get('/analyst/runs/{thread_id}/soc/lookup')
def soc_lookup(thread_id: str, x_demo_key: str = Header(default='')):
    """What the authentication logs show for this case's user, so the alert starts from the system's record."""
    role, _ = actor(x_demo_key)
    if role != 'analyst': raise HTTPException(403, 'Analyst-only endpoint')
    record = store.case(thread_id)
    if not record: raise HTTPException(404, 'Unknown run')
    module = handler_module()
    if module is None or not hasattr(module, 'lookup'):
        raise HTTPException(503, 'No connected harness can read the authentication logs')
    try:
        found = logged_event(module, record)
    except Exception as exc:
        raise HTTPException(503, f'Could not read the authentication logs: {exc}') from exc
    if not found:
        raise HTTPException(404, 'The authentication logs show no denied sign-in for this user'
                            if not record.get('event_id') else f"The authentication logs show no event {record['event_id']}")
    return {**found, 'alert_id': f"ALT-{thread_id}", 'user_id': record['owner'], 'source': record.get('source', 'report')}


def logged_event(module, record):
    """The sign-in a case is about: the event an identity provider alert names, or the latest denial."""
    if record.get('event_id'):
        return module.lookup_event(record['event_id']) if hasattr(module, 'lookup_event') else None
    return module.lookup(record['owner'])


@app.post('/analyst/runs/{thread_id}/soc/execute')
def run_soc(thread_id: str, payload: VerifiedAlert, x_demo_key: str = Header(default='')):
    role, _ = actor(x_demo_key)
    if role != 'analyst': raise HTTPException(403, 'Analyst-only endpoint')
    record = store.case(thread_id)
    if not record: raise HTTPException(404, 'Unknown run')
    if record['status'] != 'AWAITING_ANALYST':
        raise HTTPException(409, 'Intake must be complete and awaiting analyst review')
    if payload.user_id != record['owner']:
        raise HTTPException(403, 'Alert user is outside this intake scope')
    if not bridge.available():
        raise HTTPException(503, 'Chapter 6 handlers not configured; no simulated SOC decision will run')
    module = handler_module()
    if module is not None and hasattr(module, 'lookup'):
        # Check the form against the authentication logs before this case's one SOC run is used up.
        found = logged_event(module, record)
        if not found or found['source_ip'] != payload.source_ip:
            raise HTTPException(422, f"The authentication logs show {found['source_ip'] if found else 'no denied sign-in'}, "
                                     f"not {payload.source_ip}. Aegis builds the alert from the logs, not the form.")
    # The UI hands off analyst-supplied *lab* alert fields, not the employee claim.
    # The existing Chapter 6 harness must verify and authorize evidence in its handlers.
    alert = payload.model_dump(mode='json')
    reserve = store.reserve_soc_run(thread_id, alert)
    if reserve == 'already_started': raise HTTPException(409, 'SOC run already started')
    if reserve != 'ok': raise HTTPException(409, 'Not eligible for SOC run')
    try:
        result = workflow().run_soc(thread_id, alert)
        store.finish_soc_run(thread_id, result)
    except Exception as exc:
        store.fail_soc_run(thread_id, str(exc))
        raise HTTPException(503, f'SOC graph/handler failed: {exc}') from exc
    return {'status':'REVIEW_REQUIRED','triage':result['triage'], 'investigation':result['investigation']}


@app.get('/runs/{thread_id}/events')
def stream_events(thread_id: str, x_demo_key: str = Header(default='')):
    rec = store.case(thread_id)
    if not rec: raise HTTPException(404, 'Unknown run')
    role = view(rec, x_demo_key)
    employee_events = {'INTAKE_CREATED','QUESTION_REQUESTED','ANSWER_RECORDED','GRAPH_PAUSED','GRAPH_RESUMED'}

    def messages():
        for event in store.events(thread_id):
            if role == 'employee' and event['type'] not in employee_events:
                continue
            # Never stream raw text from checkpoints or internal SOC tool arguments.
            yield f"id: {event['seq']}\nevent: {event['type']}\ndata: {json.dumps(event['payload'])}\n\n"

    return StreamingResponse(messages(), media_type='text/event-stream',
                             headers={'Cache-Control':'no-cache','X-Content-Type-Options':'nosniff'})
