import os
os.environ['AEGIS_WORKFLOW_ENGINE'] = 'legacy'
os.environ['AEGIS_DEMO_DB'] = '/tmp/aegis_ch07_test.sqlite3'
from pathlib import Path
Path(os.environ['AEGIS_DEMO_DB']).unlink(missing_ok=True)
from fastapi.testclient import TestClient
from app.api import app

client = TestClient(app)
EMP = {'X-Demo-Key':'employee-demo-only'}
SOC = {'X-Demo-Key':'analyst-demo-only'}

def start():
    r=client.post('/reports',json={'report':'I got a weird sign-in prompt'},headers=EMP)
    assert r.status_code==200
    return r.json()['thread_id']

def test_submission_and_access():
    tid=start()
    assert client.get(f'/runs/{tid}', headers=EMP).status_code==200
    assert client.get(f'/runs/{tid}',headers=SOC).status_code==200
    assert client.get(f'/runs/{tid}').status_code==401
    assert client.post('/reports',json={'report':'Something happened'},headers=SOC).status_code==403

def test_answer_is_not_a_decision_and_replay_is_rejected():
    tid=start()
    data=client.get(f'/runs/{tid}',headers=EMP).json()
    answer={'question_id':data['question_id'],'version':data['version'],'answer':'Yes'}
    r=client.post(f'/runs/{tid}/answers',json=answer,headers=EMP)
    assert r.status_code==200
    assert r.json()['status']=='AWAITING_ANALYST'
    assert client.post(f'/runs/{tid}/answers',json=answer,headers=EMP).status_code==409
    assert client.get(f'/runs/{tid}',headers=SOC).json()['answer']=='Yes'

def test_analyst_cannot_answer_employee_question():
    tid=start()
    data=client.get(f'/runs/{tid}',headers=EMP).json()
    a={'question_id':data['question_id'],'version':data['version'],'answer':'No'}
    assert client.post(f'/runs/{tid}/answers',json=a,headers=SOC).status_code==403

def test_question_id_must_match():
    tid=start()
    data=client.get(f'/runs/{tid}',headers=EMP).json()
    a={'question_id':'forged','version':data['version'],'answer':'No'}
    assert client.post(f'/runs/{tid}/answers',json=a,headers=EMP).status_code==409

def test_event_filter():
    tid=start()
    d=client.get(f'/runs/{tid}',headers=EMP).json()
    client.post(f'/runs/{tid}/answers',headers=EMP,json={'question_id':d['question_id'],'version':d['version'],'answer':'Not sure'})
    emp=client.get(f'/runs/{tid}/events',headers=EMP).text
    soc=client.get(f'/runs/{tid}/events',headers=SOC).text
    assert 'ANALYST_REVIEW_REQUIRED' not in emp
    assert 'ANALYST_REVIEW_REQUIRED' in soc
    assert 'QUESTION_REQUESTED' in emp

def test_validation():
    assert client.post('/reports',json={'report':'x'},headers=EMP).status_code==422


def test_analyst_queue_only_for_analyst():
    tid = start()
    r = client.get('/analyst/intakes', headers=SOC)
    assert r.status_code == 200
    assert any(x['id'] == tid for x in r.json()['cases'])
    assert client.get('/analyst/intakes', headers=EMP).status_code == 403
    assert client.get('/analyst/intakes').status_code == 401


def test_analyst_queue_reports_real_status():
    tid = start()
    d = client.get(f'/runs/{tid}',headers=EMP).json()
    client.post(f'/runs/{tid}/answers',headers=EMP,
        json={'question_id': d['question_id'], 'version': d['version'], 'answer':'No'})
    queue = client.get('/analyst/intakes',headers=SOC).json()['cases']
    found = next(x for x in queue if x['id'] == tid)
    assert found['status'] == 'AWAITING_ANALYST'
    assert 'answer' not in found  # queue returns a minimal case summary


def test_only_an_analyst_can_raise_an_identity_provider_alert():
    assert client.post('/analyst/idp_alerts', json={'event_id': 'evt-00027'}, headers=EMP).status_code == 403
    assert client.post('/analyst/idp_alerts', json={'event_id': 'not-an-event'}, headers=SOC).status_code == 422
    assert client.get('/employee/questions', headers=SOC).status_code == 403
