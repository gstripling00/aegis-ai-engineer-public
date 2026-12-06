"""Harness checks: who may call what, and what a final decision must satisfy (Chapters 5 to 7)."""
from __future__ import annotations

from .contracts import Decision, State

ALLOWED = {
    "triage": {"ip_lookup", "login_history"},
    "investigation": {"recall_incidents", "get_user_context", "search_auth_logs", "retrieve_playbook"},
}
TRIAGE_REQUIRED = {"ip_lookup", "login_history"}


def authorize(agent: str, tool: str, identifier: str, incident: dict) -> tuple[bool, str]:
    """Role and scope (Listing 5.1): the tool must be the agent's, the identifier the incident's."""
    if tool not in ALLOWED[agent]:
        return False, f"{agent} may not call {tool}"
    if identifier not in {incident["user_id"], incident["source_ip"]}:
        return False, f"{identifier} is outside this incident"
    return True, "authorized"


def retrieved_chunks(observations) -> set[str]:
    return {r["chunk_id"] for o in observations if o.tool == "retrieve_playbook"
            for r in o.content.get("records", [])}


def check_citations(decision: Decision, observations) -> None:
    """Every evidence ID names an observation from this run or a chunk retrieval returned (Ch 6)."""
    known = {o.observation_id for o in observations} | retrieved_chunks(observations)
    known.add("alert:" + decision.alert_id)
    unknown = [e for e in decision.evidence_ids if e not in known]
    if unknown:
        raise ValueError(f"Unknown citations: {unknown}")


def validate_claim_trust(decision: Decision, values: dict) -> None:
    """A user's claim can raise risk. Only an analyst's verification can lower it (Ch 7, R15)."""
    claimed = values.get("user_initiated", {}).get("value") == "yes"
    verified = values.get("verified_by_analyst", {}).get("value") == "confirmed"
    if decision.status == "CLOSE" and claimed and not verified:
        raise ValueError("A user's claim alone can't close an alert")


def validate_final(state: State, decision: Decision) -> None:
    """The final check (R12): right alert, every required source checked, real citations,
    missing evidence named, and the claim-trust rule for intake alerts."""
    if decision.alert_id != state.alert.alert_id:
        raise ValueError("Wrong alert")
    required = set(TRIAGE_REQUIRED)
    if state.agent == "investigation":
        required |= ALLOWED["investigation"]
    if not required <= {o.tool for o in state.observations}:
        raise ValueError("Required evidence checks incomplete")
    check_citations(decision, state.observations)
    if decision.status == "NEEDS_INVESTIGATION" and not decision.missing_evidence:
        raise ValueError("Identify missing evidence")
    for obs in state.observations:
        if obs.tool == "intake":
            validate_claim_trust(decision, obs.content)
