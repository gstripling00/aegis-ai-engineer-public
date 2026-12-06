"""The help-desk intake: slots, extraction with quotes, asking people, and pausing (Chapter 7)."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import TypedDict

from .contracts import Alert, Contract, HelpDeskReport, Slot, SlotProposal, SlotValue
from .sources import fetch_csv
from .tools import LOGIN_FIELDS

ANSWERS = ["yes", "no", "not_sure"]
MFA_REPORT_SLOTS = [
    Slot(name="source_ip", sources=["system"]),
    Slot(name="attempt_at", sources=["system"]),
    Slot(name="device_known", sources=["system"]),
    Slot(name="user_initiated", sources=["report", "user"], choices=ANSWERS,
         question="Did you start a sign-in at {attempt_at}?"),
    Slot(name="password_exposed", sources=["user"], choices=ANSWERS,
         question="In the past week, did you type your password into a page you opened from an email or message?",
         skip_if={"user_initiated": "yes"}),
    Slot(name="verified_by_analyst", sources=["analyst"], choices=["confirmed", "not_confirmed"],
         question="Call {user_id} at the number on file. Did they start the sign-in at {attempt_at}?",
         ask_if={"user_initiated": "yes"}),
]
EXTRACT_INSTRUCTIONS = (
    "Read the help-desk report. For each of these slots that the report answers, propose a value and quote the "
    "exact words that support it. Slots: user_initiated (yes, no, not_sure). Propose nothing the report doesn't say.")
PHRASES = {"no": ["didn't ask for", "wasn't me", "not me"], "yes": ["that was me", "it was me"]}


class Proposals(Contract):
    proposals: list[SlotProposal]


class IntakeState(TypedDict):
    report: dict
    values: dict
    asked: list
    status: str
    trail: list
    alert: dict | None


def when(ts: str) -> int:
    return int(datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())


def accept_proposals(report: HelpDeskReport, proposals) -> tuple[dict, int]:
    accepted, rejected = {}, 0
    allowed = {s.name: s for s in MFA_REPORT_SLOTS if "report" in s.sources}
    for p in proposals:
        slot = allowed.get(p.slot)
        quoted = bool(p.quote) and p.quote.lower() in report.text.lower()
        if slot is None or p.value not in (slot.choices or []) or not quoted:
            rejected += 1
            continue
        accepted[p.slot] = SlotValue(value=p.value, source="report", quote=p.quote)
    return accepted, rejected


def extract_offline(report: HelpDeskReport) -> list[SlotProposal]:
    found = []
    for value, phrases in PHRASES.items():
        for phrase in phrases:
            at = report.text.lower().find(phrase)
            if at >= 0:
                found.append(SlotProposal(slot="user_initiated", value=value, quote=report.text[at:at + len(phrase)]))
    found.append(SlotProposal(slot="source_ip", value="198.51.100.4", quote="my home network"))
    return found


def extractor(model):
    """A live model's extraction when one is given, the offline stand-in otherwise."""
    if model is None or not hasattr(model, "chat"):
        return extract_offline
    return lambda report: Proposals.model_validate(
        model.chat(EXTRACT_INSTRUCTIONS, report.text, Proposals)).proposals


def idp_latest_mfa_denial(user_id: str, before: int) -> dict | None:
    rows = fetch_csv("login_history.csv", set(LOGIN_FIELDS) | {"user_id"})
    denials = [r for r in rows if r["user_id"] == user_id and r["mfa_result"] == "DENIED" and when(r["timestamp"]) < before]
    if not denials:
        return None
    latest = max(denials, key=lambda r: r["timestamp"])
    return {"source_ip": latest["source_ip"], "attempt_at": latest["timestamp"],
            "device_known": latest["new_device"] == "false"}


def fill_from_systems(report: HelpDeskReport) -> dict:
    event = idp_latest_mfa_denial(report.user_id, before=report.received_at)
    if event is None:
        return {}
    return {n: SlotValue(value=str(event[n]), source="system") for n in ("source_ip", "attempt_at", "device_known")}


def accept_answer(slot: Slot, expected: str, answer: dict) -> SlotValue:
    sender = answer.get("from", "")
    ok_sender = sender.startswith("analyst:") if expected == "analyst" else sender == expected
    if not ok_sender:
        raise PermissionError("Answer from someone who wasn't asked")
    if answer.get("value") not in slot.choices:
        raise ValueError("Answer must be one of the offered choices")
    return SlotValue(value=answer["value"], source=sender)


def next_slot(state):
    values = {k: v["value"] for k, v in state["values"].items()}
    for slot in MFA_REPORT_SLOTS:
        people = [s for s in slot.sources if s in ("user", "analyst")]
        if slot.name in values or not people:
            continue
        if any(values.get(k) == v for k, v in slot.skip_if.items()):
            continue
        if any(values.get(k) != v for k, v in slot.ask_if.items()):
            continue
        return slot, people[0]
    return None, None


def new_intake(report: HelpDeskReport) -> dict:
    return {"report": report.model_dump(), "values": {}, "asked": [], "status": "COLLECTING", "trail": [], "alert": None}


def build_intake_graph(checkpointer, model=None):
    from langgraph.graph import END, START, StateGraph
    from langgraph.types import interrupt

    extract = extractor(model)

    def collect(state: IntakeState) -> dict:
        report = HelpDeskReport.model_validate(state["report"])
        accepted, rejected = accept_proposals(report, extract(report))
        values = {**state["values"], **{k: v.model_dump() for k, v in accepted.items()},
                  **{k: v.model_dump() for k, v in fill_from_systems(report).items()}}
        return {"values": values, "status": "COLLECTING",
                "trail": state["trail"] + [{"event": "extracted", "accepted": sorted(accepted), "rejected": rejected}]}

    def ask(state: IntakeState) -> dict:
        slot, audience = next_slot(state)
        if slot is None:
            return {"status": "READY"}
        report = HelpDeskReport.model_validate(state["report"])
        fields = {"user_id": report.user_id, **{k: v["value"] for k, v in state["values"].items()}}
        expected = f"user:{report.user_id}" if audience == "user" else "analyst"
        request = {"slot": slot.name, "to": expected, "question": slot.question.format(**fields), "choices": slot.choices}
        while True:
            answer = interrupt(request)
            try:
                value = accept_answer(slot, expected, answer)
                break
            except (PermissionError, ValueError) as err:
                request = {**request, "rejected": str(err)}
        return {"values": {**state["values"], slot.name: value.model_dump()}, "asked": state["asked"] + [slot.name],
                "trail": state["trail"] + [{"event": "filled", "slot": slot.name, "source": value.source}]}

    def to_alert(state: IntakeState) -> dict:
        report = HelpDeskReport.model_validate(state["report"])
        v = {k: x["value"] for k, x in state["values"].items()}
        alert = Alert(alert_id="ALT-" + report.report_id, user_id=report.user_id, source_ip=v["source_ip"],
                      failed_attempts=1, successful_attempts=0, device_known=v["device_known"] == "True")
        return {"alert": alert.model_dump(), "trail": state["trail"] + [{"event": "ready", "asked": state["asked"]}]}

    graph = StateGraph(IntakeState)
    graph.add_node("collect", collect)
    graph.add_node("ask", ask)
    graph.add_node("to_alert", to_alert)
    graph.add_edge(START, "collect")
    graph.add_edge("collect", "ask")
    graph.add_conditional_edges("ask", lambda s: "to_alert" if s["status"] in ("READY", "EXPIRED") else "ask",
                                ["ask", "to_alert"])
    graph.add_edge("to_alert", END)
    return graph.compile(checkpointer=checkpointer)
