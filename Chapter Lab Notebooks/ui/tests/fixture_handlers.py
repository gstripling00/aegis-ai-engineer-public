"""TEST-ONLY deterministic fixtures. Never use these as production SOC handlers."""

def triage(alert):
    return {'decision': {
        'alert_id': alert['alert_id'], 'status':'NEEDS_INVESTIGATION',
        'risk_level':'HIGH', 'reason':'Test fixture routes suspicious login to Investigation',
        'missing_evidence':['auth_log'], 'evidence_ids':['synthetic:test']}}


def investigation(case_id, alert, triage_decision):
    return {'decision': {
        'alert_id': alert['alert_id'], 'status':'ESCALATE',
        'risk_level':'HIGH', 'reason':'Test fixture returns an escalation without real tool calls',
        'missing_evidence':[], 'evidence_ids':['synthetic:test']}}


def unsafe_close(alert):
    return {'decision': {
        'alert_id':alert['alert_id'], 'status':'CLOSE','risk_level':'LOW',
        'reason':'Employee says they signed in','missing_evidence':[], 'evidence_ids':[]}}
