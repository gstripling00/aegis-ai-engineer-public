package aegis.remediation_test

import data.aegis.remediation

approved := {"by": "analyst:a17"}

test_contain_a_compromised_account if {
    remediation.allow with input as {"approval": approved, "plan": {"actions": [
        {"name": "revoke_sessions", "target": "user:userid123"},
        {"name": "block_ip", "target": "ip:198.51.100.4"}]}}
}

test_never_block_the_corporate_vpn if {
    not remediation.allow with input as {"approval": approved, "plan": {"actions": [
        {"name": "block_ip", "target": "ip:192.0.2.10"}]}}
}

test_never_touch_a_protected_account if {
    not remediation.allow with input as {"approval": approved, "plan": {"actions": [
        {"name": "revoke_sessions", "target": "user:userid131"}]}}
}

test_only_analysts_approve if {
    not remediation.allow with input as {"approval": {"by": "user:userid118"}, "plan": {"actions": [
        {"name": "block_ip", "target": "ip:198.51.100.4"}]}}
}

test_action_must_match_target_kind if {
    not remediation.allow with input as {"approval": approved, "plan": {"actions": [
        {"name": "block_ip", "target": "user:userid123"}]}}
}
