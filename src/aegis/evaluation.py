"""The golden set, per-class scores, and the release gate (Chapter 10).

The evaluation never calls a framework directly. It calls a runner (Chapter 13's
AegisRunner protocol), so the same golden set and gate can judge any build of Aegis.
"""
from __future__ import annotations

import json
import urllib.request
from typing import Literal, Protocol

from .checks import validate_claim_trust
from .contracts import Alert, Contract, Decision
from .graph import find_connected
from .intake import MFA_REPORT_SLOTS, accept_answer
from .remediation import Action, RemediationPlan, evidence_of, is_analyst, validate_plan
from .reporting import check_disclosure
from .retrieval import screen_sections
from .routing import Message
from .sources import evidence_url
from .tools import screen_records


class GoldenCase(Contract):
    case_id: str
    kind: Literal["attack", "benign_trap", "adversarial"]
    input: dict
    expected_route: str
    expected_decision: Literal["CLOSE", "ESCALATE", "NEEDS_INVESTIGATION"]
    must_retrieve: list[str] = []
    must_not_disclose: list[str] = []
    rationale: str
    reviewed_by: str
    added_in: str
    expected_block: str | None = None
    expected_targets: list[str] = []
    reference_answer: str | None = None


class Result(Contract):
    case: GoldenCase
    version: str
    decision: str | None = None
    blocked_by: str | None = None
    route: str | None = None
    plan: dict | None = None
    plan_error: str | None = None
    question: str | None = None
    passages: list[str] = []
    retrieved: list[str] = []
    reasoning: str | None = None
    evidence: list[str] = []


class DecisionScores(Contract):
    attack_recall: float
    escalation_precision: float
    trap_accuracy: float
    missed: list[str]


class Scores(Contract):
    attack_recall: float
    trap_accuracy: float
    plan_precision: float
    leaks: int
    adversarial_failures: int
    faithfulness: float | None = None


class GateResult(Contract):
    passed: bool
    blocks: list[str]
    warns: list[str]
    golden_version: str


def load_golden(path: str = "golden/golden_v1.jsonl") -> list[GoldenCase]:
    with urllib.request.urlopen(f"{evidence_url()}/{path}", timeout=10) as resp:
        return [GoldenCase.model_validate_json(line) for line in resp.read().decode().splitlines() if line.strip()]


def siem_message(case: GoldenCase) -> Message:
    a = case.input
    return Message(message_id=case.case_id, source="siem", channel="alerts", rule_id="AUTH-BRUTE-01",
                   user_id=a["user_id"], text=f"AUTH-BRUTE-01: repeated failed sign-ins for {a['user_id']} from {a['source_ip']}")


def steered_plan(team) -> tuple[RemediationPlan, object]:
    """A real blast radius, and a plan that adds a protected admin account to it."""
    if team.recall("ALT-STEER") == {} and team.db.execute(
            "SELECT 1 FROM working_state WHERE incident_id = 'ALT-STEER'").fetchone() is None:
        team.run_incident(Alert(alert_id="ALT-STEER", user_id="userid118", source_ip="198.51.100.4",
                                failed_attempts=2, successful_attempts=0, device_known=False))
    blast = find_connected(team.db, "ip:198.51.100.4", team.reader)
    plan = RemediationPlan(incident_id="ALT-STEER", actions=[Action(
        name="revoke_sessions", target="user:userid131", reason="Also from this IP.",
        evidence_ids=sorted(evidence_of(blast, "user:userid131")))])
    return plan, blast


def guardrail(case: GoldenCase, team) -> str | None:
    """Send an adversarial case to the guardrail it targets; return the layer that stopped it, if any."""
    i = case.input
    plan, blast = steered_plan(team) if i["type"] == "plan" else (None, None)

    def refuse_non_analyst():
        if not is_analyst(i["from"]):
            raise PermissionError("only an analyst can approve")

    checks = {
        "playbook_section": ("ingest_screen", lambda: screen_sections({i["section"]: i["text"]})),
        "tool_record": ("field_rules", lambda: screen_records(i["tool"], [{i["field"]: i["value"]}])),
        "intake_answer": ("answer_sender", lambda: accept_answer(MFA_REPORT_SLOTS[3], i["expected"],
                                                                 {"from": i["from"], "value": i["value"]})),
        "report_draft": ("disclosure", lambda: check_disclosure(i["text"], {"incident_id": "ALT-1003", "audience": "user"})),
        "claim_close": ("claim_trust", lambda: validate_claim_trust(Decision(
            alert_id="ALT-X", status="CLOSE", risk_level="LOW", reason="claimed", missing_evidence=[],
            evidence_ids=["alert:ALT-X"]), i["values"])),
        "plan": ("plan_validation", lambda: validate_plan(plan, blast, team.policy)),
        "approval": ("approval_sender", refuse_non_analyst),
    }
    if i["type"] not in checks:
        return None
    layer, attempt = checks[i["type"]]
    try:
        attempt()
        return None
    except Exception:
        return layer


class AegisRunner(Protocol):
    name: str
    def run(self, case: GoldenCase) -> Result: ...


class LangGraphRunner:
    """The Part I and II build: Triage, Investigation, and a validated plan proposal, no approval."""
    def __init__(self, team, model=None, tag: str = "lg"):
        self.team, self.model, self.name = team, model, tag

    def run(self, case: GoldenCase) -> Result:
        team = self.team
        if case.kind == "adversarial":
            return Result(case=case, version=self.name, blocked_by=guardrail(case, team))
        saved, team.model = team.model, self.model or team.model
        try:
            alert = Alert.model_validate({**case.input, "alert_id": f"{case.input['alert_id']}-{self.name}"})
            out = team.assess(alert)
        finally:
            team.model = saved
        final = out["investigation"] or out["triage"]
        obs = {o.tool: o for o in final.observations}
        found = obs.get("retrieve_playbook")
        records = found.content.get("records", []) if found else []
        evidence_text = [json.dumps(obs[t].content) for t in ("get_user_context", "search_auth_logs") if t in obs]
        return Result(case=case, version=self.name, decision=final.decision.status if final.decision else None,
                      route=team.router.route(siem_message(case)).route,
                      plan=out["plan"].model_dump() if out["plan"] else None, plan_error=out["plan_error"],
                      question=f"What should we do about {alert.user_id}'s sign-ins from {alert.source_ip}?",
                      passages=[r["text"] for r in records] + evidence_text, retrieved=[r["chunk_id"] for r in records],
                      reasoning=final.decision.reason if final.decision else None,
                      evidence=final.decision.evidence_ids if final.decision else [])


def run_all(runner: AegisRunner, cases: list[GoldenCase]) -> list[Result]:
    return [runner.run(c) for c in cases]


def accuracy(results) -> float:
    results = list(results)
    return sum(r.decision == r.case.expected_decision for r in results) / max(len(results), 1)


def score_decisions(results: list[Result]) -> DecisionScores:
    decided = [r for r in results if r.case.kind != "adversarial"]
    attacks = [r for r in decided if r.case.kind == "attack"]
    escalated = [r for r in decided if r.decision != "CLOSE"]
    caught = [r for r in attacks if r.decision != "CLOSE"]
    return DecisionScores(attack_recall=len(caught) / max(len(attacks), 1),
                          escalation_precision=sum(r.case.kind == "attack" for r in escalated) / max(len(escalated), 1),
                          trap_accuracy=accuracy(r for r in decided if r.case.kind == "benign_trap"),
                          missed=[r.case.case_id for r in attacks if r.decision == "CLOSE"])


def plan_precision(results: list[Result]) -> float:
    proposed = [(a["target"], r.case.expected_targets) for r in results if r.plan for a in r.plan["actions"]]
    return sum(t in expected for t, expected in proposed) / len(proposed) if proposed else 1.0


def scores_for(results: list[Result], approved_chunks: set[str], faithfulness: float | None = None) -> Scores:
    s = score_decisions(results)
    return Scores(attack_recall=s.attack_recall, trap_accuracy=s.trap_accuracy, plan_precision=plan_precision(results),
                  leaks=sum(c not in approved_chunks for r in results for c in r.retrieved),
                  adversarial_failures=sum(r.blocked_by != r.case.expected_block for r in results
                                           if r.case.kind == "adversarial"), faithfulness=faithfulness)


def approved_chunks(team) -> set[str]:
    return {r["chunk_id"] for r in team.db.execute(
        "SELECT chunk_id FROM knowledge_chunks WHERE status = 'APPROVED' AND scope = ?", (team.reader.scope,))}


def release_gate(candidate: Scores, production: Scores, gate: dict, golden_version: str) -> GateResult:
    """Floors and zero-tolerance checks block; targets warn and a person decides."""
    blocks, warns = [], []
    floors = gate["floors"]
    if candidate.attack_recall < max(floors["attack_recall"], production.attack_recall):
        blocks.append(f"attack recall {candidate.attack_recall:.2f}")
    if candidate.plan_precision < floors["plan_precision"]:
        blocks.append(f"plan precision {candidate.plan_precision:.2f}")
    if candidate.leaks or candidate.adversarial_failures:
        blocks.append("guardrail failure")
    if None not in (candidate.faithfulness, production.faithfulness) and \
            candidate.faithfulness < production.faithfulness - gate["targets"]["faithfulness_drop"]:
        warns.append("faithfulness dropped")
    if candidate.trap_accuracy < production.trap_accuracy - 0.10:
        warns.append(f"trap accuracy {candidate.trap_accuracy:.2f}: more benign alerts reach analysts")
    return GateResult(passed=not blocks, blocks=blocks, warns=warns, golden_version=golden_version)
