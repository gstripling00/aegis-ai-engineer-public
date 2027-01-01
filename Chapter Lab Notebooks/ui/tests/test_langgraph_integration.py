"""Runs under Colab after pip install -r requirements.txt.
In environments without LangGraph, these tests are explicitly SKIPPED, not passed.
"""
import os
import json
from datetime import datetime, timezone
import pytest
pytest.importorskip('langgraph')
pytest.importorskip('langgraph.checkpoint.sqlite')

from fastapi.testclient import TestClient
from app import store, api, bridge
from app.workflow import WorkflowService

EMP={'X-Demo-Key':'employee-demo-only'}
SOC={'X-Demo-Key':'analyst-demo-only'}

@pytest.fixture
def running(tmp_path, monkeypatch):
    monkeypatch.setattr(store, 'DB', tmp_path/'demo.sqlite3')
    monkeypatch.setattr(api, 'ENGINE', 'langgraph')
    engine = WorkflowService(tmp_path/'checkpoints.sqlite3')
    monkeypatch.setattr(api, 'workflow', lambda: engine)
    return TestClient(api.app), engine, tmp_path


def begin(client):
    response=client.post('/reports',json={'report':'I got a weird sign-in prompt'},headers=EMP)
    assert response.status_code==200,response.text
    tid=response.json()['thread_id']
    rec=client.get(f'/runs/{tid}',headers=EMP).json()
    return tid,rec


def answer(client,tid,rec,text='No'):
    return client.post(f'/runs/{tid}/answers',headers=EMP,
                       json={'question_id':rec['question_id'],'version':rec['version'],'answer':text})


def test_actual_interrupt_and_resume(running):
    client,engine,_=running
    tid,rec=begin(client)
    assert rec['status']=='WAITING_FOR_EMPLOYEE'
    graph=client.get(f'/analyst/runs/{tid}/graph',headers=SOC).json()
    assert 'ask' in graph['next']
    assert graph['checkpoint_steps']
    assert client.get(f'/analyst/runs/{tid}/graph',headers=EMP).status_code==403
    result=answer(client,tid,rec,'Yes')
    assert result.status_code==200,result.text
    assert answer(client,tid,rec,'No').status_code==409
    after=client.get(f'/analyst/runs/{tid}/graph',headers=SOC).json()
    assert after['stage']=='AWAITING_ANALYST'
    assert after['next']==['analyst_review']        # the second human pause
    soc=client.get(f'/analyst/runs/{tid}/soc',headers=SOC).json()
    assert soc['run'] is None
    emp_events=client.get(f'/runs/{tid}/events',headers=EMP).text
    assert 'SOC_REVIEW_REQUIRED' not in emp_events
    assert 'ANALYST_REVIEW_REQUIRED' not in emp_events


def test_sqlite_persistence_across_new_engine_instance(running):
    client,engine,tmp=running
    tid,rec=begin(client)
    # Simulates a service restart with another connection to the checkpoint DB.
    after_restart = WorkflowService(tmp/'checkpoints.sqlite3')
    assert after_restart.details(tid)['next']==['ask']
    reserved=store.reserve_graph_answer(tid,'userid122',rec['question_id'],'No',rec['version'])
    assert reserved=='ok'
    resumed=after_restart.resume(store.case(tid))
    assert resumed['stage']=='AWAITING_ANALYST'
    assert after_restart.resume(store.case(tid))['already_completed'] is True
    assert store.finish_graph_resume(tid) is True
    assert store.finish_graph_resume(tid) is False


def test_optional_chapter6_graph_routes_to_investigation(running,monkeypatch):
    client,engine,_=running
    monkeypatch.setenv('AEGIS_TRIAGE_HANDLER','tests.fixture_handlers:triage')
    monkeypatch.setenv('AEGIS_INVESTIGATION_HANDLER','tests.fixture_handlers:investigation')
    tid,rec=begin(client)
    assert answer(client,tid,rec).status_code==200
    alert={
        'alert_id':'ALT-1003', 'user_id':'userid122', 'source_ip':'198.51.100.42',
        'event_time':'2026-12-01T12:00:00+00:00', 'alert_type':'suspicious_login',
        'country':'US','device_id':'unknown-test-device'}
    result=client.post(f'/analyst/runs/{tid}/soc/execute',headers=SOC,json=alert)
    assert result.status_code==200,result.text
    d=result.json()
    assert d['triage']['status']=='NEEDS_INVESTIGATION'
    assert d['investigation']['status']=='ESCALATE'
    graph=client.get(f'/analyst/runs/{tid}/soc/graph',headers=SOC).json()
    assert graph['next']==[]
    assert len(graph['checkpoint_steps']) >= 3
    assert client.post(f'/analyst/runs/{tid}/soc/execute',headers=SOC,json=alert).status_code==409
    assert client.get(f'/analyst/runs/{tid}/soc',headers=EMP).status_code==403


def test_unsafe_low_or_close_is_blocked(running,monkeypatch):
    client,engine,_=running
    monkeypatch.setenv('AEGIS_TRIAGE_HANDLER','tests.fixture_handlers:unsafe_close')
    monkeypatch.setenv('AEGIS_INVESTIGATION_HANDLER','tests.fixture_handlers:investigation')
    tid,rec=begin(client)
    assert answer(client,tid,rec,'Yes').status_code==200
    payload={'alert_id':'ALT-1004','user_id':'userid122','source_ip':'198.51.100.42',
             'event_time':'2026-12-01T12:00:00+00:00','country':'US','device_id':'device'}
    result=client.post(f'/analyst/runs/{tid}/soc/execute',json=payload,headers=SOC)
    assert result.status_code==503
    status=client.get(f'/analyst/runs/{tid}/soc',headers=SOC).json()['run']
    assert status['status']=='FAILED'
    assert status['triage'] is None


def test_unconfigured_soc_fails_closed(running,monkeypatch):
    client,engine,_=running
    monkeypatch.delenv('AEGIS_TRIAGE_HANDLER',raising=False)
    monkeypatch.delenv('AEGIS_INVESTIGATION_HANDLER',raising=False)
    tid,rec=begin(client)
    assert answer(client,tid,rec).status_code==200
    payload={'alert_id':'ALT-1004','user_id':'userid122','source_ip':'198.51.100.42',
             'event_time':'2026-12-01T12:00:00+00:00','country':'US','device_id':'device'}
    response=client.post(f'/analyst/runs/{tid}/soc/execute',headers=SOC,json=payload)
    assert response.status_code==503
    assert client.get(f'/analyst/runs/{tid}/soc',headers=SOC).json()['run'] is None


def test_graph_map_shape_and_refusals(running):
    """The map is drawn from the compiled graphs, and the break-it attempts are refused."""
    client, _, _ = running
    tid, rec = begin(client)
    paused = client.get(f'/analyst/runs/{tid}/graph', headers=SOC).json()
    assert paused['nodes'] == ['prepare', 'ask', 'record_claim', 'analyst_review'] and paused['next'] == ['ask']
    soc = client.get(f'/analyst/runs/{tid}/soc/graph', headers=SOC).json()
    assert soc['found'] is False and set(soc['nodes']) == {'triage', 'investigation'}
    assert answer(client, tid, rec).status_code == 200
    assert answer(client, tid, rec).status_code == 409          # the same answer, replayed
    assert client.get('/analyst/intakes', headers=EMP).status_code == 403
    done = client.get(f'/analyst/runs/{tid}/graph', headers=SOC).json()
    assert done['next'] == ['analyst_review'] and len(done['checkpoint_steps']) > len(paused['checkpoint_steps'])


def review(client, tid, **body):
    version = client.get(f'/runs/{tid}', headers=SOC).json()['version']
    return client.post(f'/analyst/runs/{tid}/review', headers=SOC, json={'version': version, **body})


def test_review_escalate_ends_the_graph(running):
    client, _, _ = running
    tid, rec = begin(client)
    assert review(client, tid, decision='escalate').status_code == 409      # not answered yet
    assert answer(client, tid, rec).status_code == 200
    result = review(client, tid, decision='escalate', note='Unrecognized device')
    assert result.status_code == 200 and result.json()['status'] == 'ESCALATED'
    graph = client.get(f'/analyst/runs/{tid}/graph', headers=SOC).json()
    assert graph['next'] == [] and graph['stage'] == 'ESCALATED'
    assert review(client, tid, decision='escalate').status_code == 409      # one review per pause
    assert client.post(f'/analyst/runs/{tid}/review', headers=EMP,
                       json={'decision': 'close', 'version': 1}).status_code == 403


def test_close_needs_the_analysts_own_verification(running):
    client, _, _ = running
    tid, rec = begin(client)
    assert answer(client, tid, rec, 'Yes').status_code == 200
    refused = review(client, tid, decision='close')
    assert refused.status_code == 422 and 'R15' in refused.json()['detail']
    assert client.get(f'/runs/{tid}', headers=SOC).json()['status'] == 'AWAITING_ANALYST'
    closed = review(client, tid, decision='close', verified_by_analyst=True, note='Called back on file number')
    assert closed.status_code == 200 and closed.json()['status'] == 'CLOSED'


def test_follow_up_pauses_the_graph_again(running):
    client, _, _ = running
    tid, rec = begin(client)
    assert answer(client, tid, rec).status_code == 200
    assert review(client, tid, decision='follow_up', follow_up_question='Anything').status_code == 422
    question = store.FOLLOW_UPS[0]
    assert review(client, tid, decision='follow_up', follow_up_question=question).status_code == 200
    again = client.get(f'/runs/{tid}', headers=EMP).json()
    assert again['status'] == 'WAITING_FOR_EMPLOYEE' and again['question'] == question
    graph = client.get(f'/analyst/runs/{tid}/graph', headers=SOC).json()
    assert graph['next'] == ['ask']
    assert answer(client, tid, rec).status_code == 409                       # the old question is closed
    assert answer(client, tid, again).status_code == 200                     # the new one is answered
    assert client.get(f'/analyst/runs/{tid}/graph', headers=SOC).json()['next'] == ['analyst_review']
    assert review(client, tid, decision='escalate').json()['status'] == 'ESCALATED'
    events = [e for e in client.get(f'/runs/{tid}/events', headers=SOC).text.split('\n') if e.startswith('event: ')]
    assert events.count('event: GRAPH_PAUSED') == 4 and 'event: REVIEW_COMPLETED' in events
