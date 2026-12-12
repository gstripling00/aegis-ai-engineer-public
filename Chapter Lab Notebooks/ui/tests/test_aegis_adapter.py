"""The connected Aegis: real Triage and Investigation on the bundled data, through the app's own API.

Loads aegis_runtime.py once (about five seconds) and runs on the scripted model, so results are fixed.
"""
import pytest
pytest.importorskip('langgraph')
pytest.importorskip('sqlite_vec')

from fastapi.testclient import TestClient
from app import store, api
from app.workflow import WorkflowService
import aegis_ch6_adapter as adapter

EMP = {'X-Demo-Key': 'employee-demo-only'}
SOC = {'X-Demo-Key': 'analyst-demo-only'}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv('AEGIS_TRIAGE_HANDLER', 'aegis_ch6_adapter:triage')
    monkeypatch.setenv('AEGIS_INVESTIGATION_HANDLER', 'aegis_ch6_adapter:investigate')
    monkeypatch.setattr(store, 'DB', tmp_path / 'demo.sqlite3')
    monkeypatch.setattr(api, 'ENGINE', 'langgraph')
    engine = WorkflowService(tmp_path / 'checkpoints.sqlite3')
    monkeypatch.setattr(api, 'workflow', lambda: engine)
    adapter.warm().result(timeout=180)
    return TestClient(api.app)


def answered(client, answer):
    tid = client.post('/reports', json={'report': 'I got a weird sign-in prompt'}, headers=EMP).json()['thread_id']
    rec = client.get(f'/runs/{tid}', headers=EMP).json()
    assert client.post(f'/runs/{tid}/answers', headers=EMP, json={
        'question_id': rec['question_id'], 'version': rec['version'], 'answer': answer}).status_code == 200
    found = client.get(f'/analyst/runs/{tid}/soc/lookup', headers=SOC).json()
    alert = {'alert_id': found['alert_id'], 'user_id': 'userid122', 'source_ip': found['source_ip'],
             'event_time': found['attempt_at'].replace('Z', '+00:00'), 'country': found['country'],
             'device_id': found['device_id'], 'alert_type': 'suspicious_login'}
    return tid, alert


def test_alert_comes_from_the_authentication_logs(client):
    tid, alert = answered(client, 'No')
    assert alert['source_ip'] == '203.0.113.128'
    forged = client.post(f'/analyst/runs/{tid}/soc/execute', headers=SOC, json={**alert, 'source_ip': '198.51.100.42'})
    assert forged.status_code == 422 and 'authentication logs' in forged.json()['detail']
    assert client.get(f'/analyst/runs/{tid}/soc', headers=SOC).json()['run'] is None    # the one run isn't used up
    ran = client.post(f'/analyst/runs/{tid}/soc/execute', headers=SOC, json=alert).json()
    assert ran['triage']['status'] == 'ESCALATE' and ran['investigation'] is None
    assert {e['tool'] for e in ran['triage']['evidence']} == {'ip_lookup', 'login_history'}


def test_claim_goes_to_investigation_which_cites_policy(client):
    tid, alert = answered(client, 'Yes')
    ran = client.post(f'/analyst/runs/{tid}/soc/execute', headers=SOC, json=alert).json()
    assert ran['triage']['status'] == 'NEEDS_INVESTIGATION' and ran['triage']['claim'] == 'yes'
    inv = ran['investigation']
    assert inv['status'] == 'ESCALATE' and all(step['done'] for step in inv['plan'])
    assert [e['tool'] for e in inv['evidence']] == ['get_user_context', 'search_auth_logs', 'recall_incidents',
                                                    'retrieve_playbook']
    assert any('@' in e for e in inv['evidence_ids'])                                   # a policy section is cited
    assert client.post(f'/analyst/runs/{tid}/soc/execute', headers=SOC, json=alert).status_code == 409


def test_identity_provider_alert_starts_without_a_report(client):
    assert client.post('/analyst/idp_alerts', json={'event_id': 'evt-99999'}, headers=SOC).status_code == 404
    raised = client.post('/analyst/idp_alerts', json={'event_id': 'evt-00027'}, headers=SOC)
    assert raised.status_code == 200
    tid = raised.json()['thread_id']
    assert tid == 'IDP-00027'
    assert client.post('/analyst/idp_alerts', json={'event_id': 'evt-00027'}, headers=SOC).status_code == 409
    # the employee didn't report it, but the question finds them
    waiting = client.get('/employee/questions', headers=EMP).json()['open']
    assert [q['id'] for q in waiting] == [tid]
    rec = client.get(f'/runs/{tid}', headers=EMP).json()
    assert rec['source'] == 'idp_alert' and rec['question'] == 'Did you start a sign-in at 2026-09-07T20:36:00Z?'
    assert client.post(f'/runs/{tid}/answers', headers=EMP, json={
        'question_id': rec['question_id'], 'version': rec['version'], 'answer': 'Yes'}).status_code == 200
    # the alert is the event the identity provider named, not the latest denied prompt
    found = client.get(f'/analyst/runs/{tid}/soc/lookup', headers=SOC).json()
    assert (found['source_ip'], found['outcome'], found['device_known']) == ('203.0.113.88', 'SUCCESS', False)
    alert = {'alert_id': found['alert_id'], 'user_id': 'userid122', 'source_ip': found['source_ip'],
             'event_time': found['attempt_at'].replace('Z', '+00:00'), 'country': found['country'],
             'device_id': found['device_id'], 'alert_type': 'suspicious_login'}
    forged = client.post(f'/analyst/runs/{tid}/soc/execute', headers=SOC, json={**alert, 'source_ip': '198.51.100.4'})
    assert forged.status_code == 422
    ran = client.post(f'/analyst/runs/{tid}/soc/execute', headers=SOC, json=alert).json()
    assert ran['triage']['status'] == 'NEEDS_INVESTIGATION' and ran['triage']['claim'] == 'yes'
    assert ran['investigation']['status'] == 'ESCALATE' and all(s['done'] for s in ran['investigation']['plan'])
    # R15: the employee's yes can't close it
    version = client.get(f'/runs/{tid}', headers=SOC).json()['version']
    closed = client.post(f'/analyst/runs/{tid}/review', headers=SOC, json={'decision': 'close', 'version': version})
    assert closed.status_code == 422 and 'R15' in closed.json()['detail']
