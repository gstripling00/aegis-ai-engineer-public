"""The records Aegis passes between its parts (Chapters 1, 5, and 7).

Every boundary is a Pydantic contract in strict mode: extra fields are refused and
nothing is quietly converted. The model proposes; these shapes decide what it may say.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Status = Literal["CLOSE", "ESCALATE", "NEEDS_INVESTIGATION"]
Risk = Literal["LOW", "MEDIUM", "HIGH"]


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Alert(Contract):
    alert_id: str = Field(min_length=1, max_length=80)
    user_id: str = Field(min_length=1, max_length=120)
    source_ip: str = Field(min_length=1, max_length=45)
    failed_attempts: int = Field(ge=0)
    successful_attempts: int = Field(ge=0)
    device_known: bool


class Decision(Contract):
    alert_id: str
    status: Status
    risk_level: Risk
    reason: str = Field(min_length=1, max_length=1000)
    missing_evidence: list[str] = Field(max_length=10)
    evidence_ids: list[str] = Field(min_length=1, max_length=20)


class Proposal(Contract):
    """One turn of a model: request one tool, or return one decision."""
    action: Literal["CALL_TOOL", "FINAL"]
    tool: str | None = Field(max_length=64)        # checked against the agent's allowlist by the harness
    decision: Decision | None


class Observation(Contract):
    observation_id: str
    tool: str
    content: dict


class Stage(Contract):
    outcome: Literal["RUNNING", "COMPLETED", "BUDGET_HALT", "REJECTED_OR_FAILED"]
    decision: Decision | None
    config_id: str
    events: list[dict]


class Incident(Contract):
    """The shared incident record: the alert, every accepted observation, each agent's stage."""
    alert: Alert
    observations: list[Observation]
    stages: dict[str, Stage]


class MemoryItem(Contract):
    source_event: str
    alert_id: str
    user_id: str
    source_ip: str
    agent: Literal["triage", "investigation"]
    recorded_at: int
    expires_at: int
    review_status: Literal["UNREVIEWED"] = "UNREVIEWED"
    decision: Decision
    config_id: str


class Policy(Contract):
    policy_id: str
    version: str
    title: str = Field(min_length=1, max_length=120)
    text: str = Field(min_length=1, max_length=2000)
    source: str
    approved_by: str
    is_example: bool


# Chapter 7: the help-desk intake
class HelpDeskReport(Contract):
    report_id: str
    user_id: str            # set by the help desk after sign-in
    received_at: int        # set by the help desk
    text: str = Field(max_length=500)   # the user's own words: untrusted


class Slot(Contract):
    name: str
    sources: list[Literal["report", "system", "user", "analyst"]]
    choices: list[str] | None = None
    question: str | None = None
    skip_if: dict[str, str] = {}
    ask_if: dict[str, str] = {}


class SlotValue(Contract):
    value: str
    source: str             # "report", "system", "user:<id>", "analyst:<id>"
    quote: str | None = None


class SlotProposal(Contract):
    slot: str
    value: str
    quote: str


@dataclass(frozen=True)
class Access:
    """The caller's trusted scope. It comes from application configuration, never from a model."""
    scope: str
    can_read: bool = True
    can_write: bool = False
    reader: str = "investigation"     # which documents' readers lists this caller is on (Ch 6)


@dataclass
class State:
    """One agent invocation, not the stored record."""
    alert: Alert
    agent: str
    observations: list[Observation] = field(default_factory=list)
    decision: Decision | None = None
    outcome: str = "RUNNING"
    events: list[dict] = field(default_factory=list)
