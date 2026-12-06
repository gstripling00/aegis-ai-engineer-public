package aegis.remediation

default allow := false

allow if {
    input.approval.by in data.analysts
    every a in input.plan.actions { action_ok(a) }
}

action_ok(a) if {
    a.name in {"revoke_sessions", "require_password_reset"}
    startswith(a.target, "user:")
    not a.target in data.protected_accounts
}

action_ok(a) if {
    a.name == "block_ip"
    startswith(a.target, "ip:")
    not corporate(trim_prefix(a.target, "ip:"))
}

corporate(ip) if {
    some cidr in data.corporate_ranges
    net.cidr_contains(cidr, ip)
}
