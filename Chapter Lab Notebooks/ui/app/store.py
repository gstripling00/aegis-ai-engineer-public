"""SQLite intake/audit store. Separate from the LangGraph SQLite checkpoint store.

No production authentication, event streaming relay, or SOC evidence in this module.
The app runs with one Uvicorn worker in Colab; production needs concurrency controls.
"""
from __future__ import annotations
import json
import os
import sqlite3
from pathlib import Path
from uuid import uuid4

DB = Path(os.getenv('AEGIS_DEMO_DB', str(Path(__file__).parent.parent / 'demo.sqlite3')))
QUESTION = 'Did you initiate the sign-in prompt?'


def connect():
    DB.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(DB), timeout=20)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    db.execute('''CREATE TABLE IF NOT EXISTS intakes (
        id TEXT PRIMARY KEY, owner TEXT NOT NULL, report TEXT NOT NULL,
        status TEXT NOT NULL, question_id TEXT, question TEXT,
        answer TEXT, version INTEGER NOT NULL DEFAULT 1)''')
    existing = {x['name'] for x in db.execute('PRAGMA table_info(intakes)').fetchall()}
    if 'mode' not in existing:
        db.execute("ALTER TABLE intakes ADD COLUMN mode TEXT NOT NULL DEFAULT 'legacy'")
    if 'pending_question_id' not in existing:
        db.execute('ALTER TABLE intakes ADD COLUMN pending_question_id TEXT')
    if 'pending_review' not in existing:
        db.execute('ALTER TABLE intakes ADD COLUMN pending_review TEXT')
    if 'disposition' not in existing:
        db.execute('ALTER TABLE intakes ADD COLUMN disposition TEXT')
    if 'source' not in existing:      # 'report' (an employee wrote in) or 'idp_alert' (the identity provider raised it)
        db.execute("ALTER TABLE intakes ADD COLUMN source TEXT NOT NULL DEFAULT 'report'")
    if 'event_id' not in existing:    # the sign-in an identity provider alert is about
        db.execute('ALTER TABLE intakes ADD COLUMN event_id TEXT')
    db.execute('''CREATE TABLE IF NOT EXISTS events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT, intake_id TEXT NOT NULL,
        type TEXT NOT NULL, payload TEXT NOT NULL,
        FOREIGN KEY (intake_id) REFERENCES intakes(id))''')
    db.execute('''CREATE TABLE IF NOT EXISTS soc_runs (
        intake_id TEXT PRIMARY KEY,
        status TEXT NOT NULL, alert_json TEXT NOT NULL,
        triage_json TEXT, investigation_json TEXT, error TEXT,
        FOREIGN KEY (intake_id) REFERENCES intakes(id))''')
    db.commit()
    return db


def add_event(db, case_id, typ, payload):
    db.execute('INSERT INTO events (intake_id,type,payload) VALUES (?,?,?)',
               (case_id, typ, json.dumps(payload)))


def create_case(owner, report, mode='legacy', source='report', event_id=None, case_id=None, question=None):
    """Open an intake. A report starts with the employee's words; an identity provider alert starts with
    no words at all, only the sign-in it's about, so its first question asks whether that sign-in was theirs."""
    if mode not in {'legacy', 'langgraph'}:
        raise ValueError('Unsupported mode')
    if source not in {'report', 'idp_alert'}:
        raise ValueError('Unsupported source')
    case_id = case_id or 'HD-' + uuid4().hex[:8].upper()
    question_id = uuid4().hex
    with connect() as db:
        db.execute('''INSERT INTO intakes
            (id,owner,report,status,question_id,question,mode,source,event_id)
            VALUES (?,?,?,?,?,?,?,?,?)''',
            (case_id, owner, report,
             'GRAPH_STARTING' if mode == 'langgraph' else 'WAITING_FOR_EMPLOYEE',
             question_id, question or QUESTION, mode, source, event_id))
        add_event(db, case_id, 'INTAKE_CREATED', {'case_id': case_id, 'source': source,
                                                  **({'event_id': event_id} if event_id else {})})
        if mode == 'legacy':
            add_event(db, case_id, 'QUESTION_REQUESTED', {'question_id':question_id, 'question':QUESTION})
    return case_id


def mark_graph_started(case_id):
    with connect() as db:
        cur = db.execute("UPDATE intakes SET status='WAITING_FOR_EMPLOYEE' WHERE id=? AND status='GRAPH_STARTING'",(case_id,))
        if cur.rowcount:
            rec = db.execute('SELECT question_id,question FROM intakes WHERE id=?',(case_id,)).fetchone()
            add_event(db, case_id, 'GRAPH_PAUSED', {'node': 'ask', 'checkpoint': True})
            add_event(db, case_id, 'QUESTION_REQUESTED', {'question_id':rec['question_id'], 'question':rec['question']})


def mark_graph_start_failed(case_id):
    with connect() as db:
        db.execute("UPDATE intakes SET status='GRAPH_START_FAILED' WHERE id=? AND status='GRAPH_STARTING'",(case_id,))
        add_event(db, case_id, 'GRAPH_START_FAILED', {'reason':'Graph failed to initialize'})


def case(case_id):
    with connect() as db:
        row = db.execute('SELECT * FROM intakes WHERE id=?', (case_id,)).fetchone()
        return dict(row) if row else None


def answer_case(case_id, owner, question_id, answer, version):
    """Preserve compatibility for old (pre-LangGraph) demo cases."""
    with connect() as db:
        row = db.execute('SELECT * FROM intakes WHERE id=?', (case_id,)).fetchone()
        if not row: return 'not_found'
        if row['owner'] != owner: return 'forbidden'
        if row['mode'] != 'legacy' or row['status'] != 'WAITING_FOR_EMPLOYEE' or row['question_id'] != question_id or row['version'] != version:
            return 'stale'
        cursor = db.execute('''UPDATE intakes SET status='AWAITING_ANALYST', answer=?, version=version+1,
            question_id=NULL, question=NULL WHERE id=? AND version=? AND status='WAITING_FOR_EMPLOYEE' ''',
            (answer,case_id,version))
        if cursor.rowcount != 1: return 'stale'
        add_event(db, case_id, 'ANSWER_RECORDED', {'answer_received': True})
        add_event(db, case_id, 'ANALYST_REVIEW_REQUIRED', {'reason':'Employee claim is not verified evidence'})
    return 'ok'


def reserve_graph_answer(case_id, owner, question_id, answer, version):
    """CAS before graph resume. A failed invocation stays RESUME_PENDING for recovery."""
    with connect() as db:
        row = db.execute('SELECT * FROM intakes WHERE id=?', (case_id,)).fetchone()
        if not row: return 'not_found'
        if row['owner'] != owner: return 'forbidden'
        if row['mode'] != 'langgraph' or row['status'] != 'WAITING_FOR_EMPLOYEE' or row['question_id'] != question_id or row['version'] != version:
            return 'stale'
        result = db.execute('''UPDATE intakes
            SET status='RESUME_PENDING', answer=?, pending_question_id=question_id,
                question_id=NULL, question=NULL, version=version+1
            WHERE id=? AND version=? AND status='WAITING_FOR_EMPLOYEE' ''',
            (answer, case_id, version))
        if result.rowcount != 1: return 'stale'
        add_event(db, case_id, 'ANSWER_RECORDED', {'answer_received': True, 'trust': 'UNVERIFIED_EMPLOYEE_CLAIM'})
    return 'ok'


def finish_graph_resume(case_id):
    with connect() as db:
        result = db.execute("UPDATE intakes SET status='AWAITING_ANALYST' WHERE id=? AND status='RESUME_PENDING'",(case_id,))
        if result.rowcount:
            add_event(db, case_id, 'GRAPH_RESUMED', {'checkpoint': True, 'node': 'ask'})
            add_event(db, case_id, 'GRAPH_PAUSED', {'node': 'analyst_review', 'checkpoint': True})
            add_event(db, case_id, 'ANALYST_REVIEW_REQUIRED', {'reason':'Employee claim needs corroboration'})
        return bool(result.rowcount)


FOLLOW_UPS = [
    'Did you approve any other sign-in prompt in the last 24 hours?',
    'Are you traveling or using a new device this week?',
    'Has anyone asked you for a sign-in code or your password recently?',
]


def reserve_review(case_id, version, decision, note='', verified=False, follow_up=None):
    """CAS before the review resume. Returns (result, payload for the graph)."""
    with connect() as db:
        row = db.execute('SELECT * FROM intakes WHERE id=?', (case_id,)).fetchone()
        if not row: return 'not_found', None
        if row['mode'] != 'langgraph' or row['status'] != 'AWAITING_ANALYST' or row['version'] != version:
            return 'stale', None
        payload = {'decision': decision, 'note': note, 'verified_by_analyst': bool(verified)}
        if decision == 'follow_up':
            payload.update(question_id=uuid4().hex, question=follow_up, version=version + 1)
        result = db.execute('''UPDATE intakes SET status='REVIEW_PENDING', pending_review=?, version=version+1
            WHERE id=? AND version=? AND status='AWAITING_ANALYST' ''', (json.dumps(payload), case_id, version))
        if result.rowcount != 1: return 'stale', None
        add_event(db, case_id, 'REVIEW_SUBMITTED', {'decision': decision})
    return 'ok', payload


def finish_review(case_id):
    """Record what the graph did with the analyst's decision."""
    with connect() as db:
        row = db.execute("SELECT * FROM intakes WHERE id=? AND status='REVIEW_PENDING'", (case_id,)).fetchone()
        if not row: return False
        payload = json.loads(row['pending_review'])
        add_event(db, case_id, 'GRAPH_RESUMED', {'checkpoint': True, 'node': 'analyst_review'})
        if payload['decision'] == 'follow_up':
            db.execute('''UPDATE intakes SET status='WAITING_FOR_EMPLOYEE', question_id=?, question=?, answer=NULL,
                pending_question_id=NULL, pending_review=NULL WHERE id=?''',
                (payload['question_id'], payload['question'], case_id))
            add_event(db, case_id, 'FOLLOW_UP_REQUESTED', {'question_id': payload['question_id']})
            add_event(db, case_id, 'GRAPH_PAUSED', {'node': 'ask', 'checkpoint': True})
            add_event(db, case_id, 'QUESTION_REQUESTED', {'question_id': payload['question_id'], 'question': payload['question']})
        else:
            final = 'ESCALATED' if payload['decision'] == 'escalate' else 'CLOSED'
            db.execute("UPDATE intakes SET status=?, disposition=?, pending_review=NULL WHERE id=?",
                       (final, payload['decision'], case_id))
            add_event(db, case_id, 'REVIEW_COMPLETED', {'decision': payload['decision'],
                                                        'verified_by_analyst': payload['verified_by_analyst']})
        return True


def events(case_id):
    with connect() as db:
        rows = db.execute('SELECT seq,type,payload FROM events WHERE intake_id=? ORDER BY seq', (case_id,)).fetchall()
    return [{'seq':r['seq'], 'type':r['type'], 'payload':json.loads(r['payload'])} for r in rows]


def list_cases(limit=100):
    with connect() as db:
        rows = db.execute('''SELECT id, owner, report, status, version, mode, source, event_id
            FROM intakes ORDER BY rowid DESC LIMIT ?''', (limit,)).fetchall()
    return [dict(r) for r in rows]


def open_questions(owner):
    """Cases waiting on this employee, newest first, including ones they didn't start."""
    with connect() as db:
        rows = db.execute('''SELECT id, source, question FROM intakes
            WHERE owner=? AND status='WAITING_FOR_EMPLOYEE' ORDER BY rowid DESC''', (owner,)).fetchall()
    return [dict(r) for r in rows]


def soc_run(case_id):
    with connect() as db:
        row = db.execute('SELECT * FROM soc_runs WHERE intake_id=?', (case_id,)).fetchone()
    if not row: return None
    d = dict(row)
    return {
        'status': d['status'],
        'alert': json.loads(d['alert_json']),
        'triage': json.loads(d['triage_json']) if d['triage_json'] else None,
        'investigation': json.loads(d['investigation_json']) if d['investigation_json'] else None,
        'error': d['error'],
    }


def reserve_soc_run(case_id, alert):
    with connect() as db:
        row = db.execute('SELECT status FROM intakes WHERE id=?',(case_id,)).fetchone()
        if not row: return 'not_found'
        if row['status'] != 'AWAITING_ANALYST': return 'not_ready'
        if db.execute('SELECT 1 FROM soc_runs WHERE intake_id=?',(case_id,)).fetchone():
            return 'already_started'
        db.execute('INSERT INTO soc_runs (intake_id,status,alert_json) VALUES (?,?,?)',
                   (case_id,'RUNNING',json.dumps(alert)))
        add_event(db, case_id, 'SOC_GRAPH_STARTED', {'alert_id':alert['alert_id']})
    return 'ok'


def finish_soc_run(case_id, result):
    with connect() as db:
        db.execute('''UPDATE soc_runs SET status='REVIEW_REQUIRED',triage_json=?,investigation_json=?
            WHERE intake_id=? AND status='RUNNING' ''',
            (json.dumps(result.get('triage')) if result.get('triage') else None,
             json.dumps(result.get('investigation')) if result.get('investigation') else None,case_id))
        if result.get('triage'):
            add_event(db, case_id, 'TRIAGE_COMPLETED', {'status':result['triage']['status'], 'risk_level':result['triage']['risk_level']})
        if result.get('investigation'):
            add_event(db, case_id, 'INVESTIGATION_COMPLETED', {'status':result['investigation']['status'], 'risk_level':result['investigation']['risk_level']})
        add_event(db, case_id, 'SOC_REVIEW_REQUIRED', {'reason':'Decisions require human review in this lab'})


def fail_soc_run(case_id, reason='Handler or graph failed; inspect server logs'):
    with connect() as db:
        db.execute("UPDATE soc_runs SET status='FAILED', error=? WHERE intake_id=? AND status='RUNNING'", (reason[:500], case_id))
        add_event(db, case_id, 'SOC_GRAPH_FAILED', {'reason': reason[:200]})
