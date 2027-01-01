# Aegis containment policy (Chapter 11). Owned by security engineering.
# Every reason to refuse is a message, so a refusal explains itself.
package aegis.containment

default allow := false

allow if count(deny) == 0

deny contains msg if {
	input.approval.role != "analyst"
	msg := sprintf("%s is not an analyst and may not approve containment", [input.approval.subject])
}

deny contains msg if {
	input.approval.subject == input.plan.proposed_by
	msg := "the approver proposed this plan; another person must approve it"
}

deny contains msg if {
	count(input.plan.actions) > data.aegis.max_actions
	msg := sprintf("%d actions exceed the limit of %d per approval", [count(input.plan.actions), data.aegis.max_actions])
}

deny contains msg if {
	some a in input.plan.actions
	not data.aegis.target_kind[a.action]
	msg := sprintf("%s is not an action Aegis may take", [a.action])
}

deny contains msg if {
	some a in input.plan.actions
	kind := data.aegis.target_kind[a.action]
	not startswith(a.target, concat("", [kind, ":"]))
	msg := sprintf("%s doesn't apply to %s", [a.action, a.target])
}

deny contains msg if {
	some a in input.plan.actions
	a.target in data.aegis.protected
	msg := sprintf("%s is protected; a person contains it by hand", [a.target])
}

deny contains msg if {
	some a in input.plan.actions
	a.action == "block_ip"
	some cidr in data.aegis.corporate_ranges
	net.cidr_contains(cidr, trim_prefix(a.target, "ip:"))
	msg := sprintf("%s is inside corporate range %s", [a.target, cidr])
}
