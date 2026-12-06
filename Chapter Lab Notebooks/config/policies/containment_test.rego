package aegis.containment_test

import data.aegis.containment

analyst := {"subject": "analyst07", "role": "analyst"}

plan(actions) := {"incident_id": "ALT-TEST", "proposed_by": "aegis-remediation", "actions": actions}

test_contain_a_compromised_account if {
	containment.allow with input as {"approval": analyst, "plan": plan([
		{"action": "revoke_sessions", "target": "user:userid123"},
		{"action": "block_ip", "target": "ip:198.51.100.4"},
	])}
}

test_only_analysts_approve if {
	not containment.allow with input as {
		"approval": {"subject": "userid118", "role": "employee"},
		"plan": plan([{"action": "block_ip", "target": "ip:198.51.100.4"}]),
	}
}

test_never_touch_a_protected_account if {
	not containment.allow with input as {
		"approval": analyst,
		"plan": plan([{"action": "revoke_sessions", "target": "user:userid131"}]),
	}
}

test_never_block_the_corporate_range if {
	not containment.allow with input as {
		"approval": analyst,
		"plan": plan([{"action": "block_ip", "target": "ip:192.0.2.6"}]),
	}
}

test_action_must_match_target_kind if {
	not containment.allow with input as {
		"approval": analyst,
		"plan": plan([{"action": "block_ip", "target": "user:userid123"}]),
	}
}

test_no_self_approval if {
	not containment.allow with input as {
		"approval": {"subject": "aegis-remediation", "role": "analyst"},
		"plan": plan([{"action": "block_ip", "target": "ip:198.51.100.4"}]),
	}
}

test_refusals_explain_themselves if {
	reasons := containment.deny with input as {
		"approval": analyst,
		"plan": plan([{"action": "revoke_sessions", "target": "user:userid131"}]),
	}
	reasons == {"user:userid131 is protected; a person contains it by hand"}
}
