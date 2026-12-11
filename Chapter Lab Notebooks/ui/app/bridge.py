"""Explicit adapter boundary for existing Chapter 6 harness execution.

Nothing here invents a triage result. Both actual handlers must be supplied by the
book's existing Aegis implementation and keep authorization, tool calls, contract
validation, and incident updates inside the Chapter 6 harness.

Environment variables point to Python callables in importable modules:
  AEGIS_TRIAGE_HANDLER=your_project.some_module:run_triage
  AEGIS_INVESTIGATION_HANDLER=your_project.some_module:run_investigation

Wrapper signatures:
    run_triage(alert: dict) -> Decision | RunResult | dict
    run_investigation(case_id: str, alert: dict, triage: dict) -> same

Adapt those wrappers to your actual Chapter 6 function signatures; do not replace
harness validation with an LLM call inside this bridge.
"""
from __future__ import annotations
import importlib
import inspect
import os
from typing import Any
from pydantic import BaseModel, Field, ConfigDict
from typing import Literal


class Decision(BaseModel):
    model_config = ConfigDict(extra='allow')
    alert_id: str
    status: Literal['CLOSE', 'ESCALATE', 'NEEDS_INVESTIGATION']
    risk_level: Literal['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
    reason: str = Field(min_length=3)
    missing_evidence: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)


def available():
    return bool(os.getenv('AEGIS_TRIAGE_HANDLER') and os.getenv('AEGIS_INVESTIGATION_HANDLER'))


def handler(var_name):
    loc = os.getenv(var_name)
    if not loc or ':' not in loc:
        raise RuntimeError(f'{var_name} must identify an authorized Chapter 6 handler (module:function)')
    module, name = loc.split(':', 1)
    fn = getattr(importlib.import_module(module), name)
    if not callable(fn):
        raise TypeError(f'{loc} is not callable')
    return fn


def normalized(result: Any, alert_id: str):
    candidate = getattr(result, 'decision', result)
    if isinstance(candidate, dict) and 'decision' in candidate:
        candidate = candidate['decision']
    if hasattr(candidate, 'model_dump'):
        candidate = candidate.model_dump()
    validated = Decision.model_validate(candidate)
    # A claim of legitimacy must not close a case or lower its risk. The
    # corroboration flag must come from harness-validated evidence, not the
    # model proposal or the employee answer.
    if validated.status == 'CLOSE' or validated.risk_level == 'LOW':
        trusted = isinstance(result, dict) and result.get('_harness_verified_legitimacy') is True
        if not trusted:
            raise ValueError('CLOSE/LOW requires harness-verified corroboration under R15')
    if validated.alert_id != alert_id:
        raise ValueError('Chapter 6 handler returned a decision for the wrong alert')
    return validated.model_dump()


def triage(alert: dict, case_id: str | None = None):
    fn = handler('AEGIS_TRIAGE_HANDLER')
    # A handler that takes case_id can read the employee's answer from the case, as a claim.
    takes_case = 'case_id' in inspect.signature(fn).parameters
    result = fn(alert, case_id=case_id) if takes_case else fn(alert)
    return normalized(result, alert['alert_id'])


def investigate(case_id: str, alert: dict, triage_decision: dict):
    result = handler('AEGIS_INVESTIGATION_HANDLER')(case_id, alert, triage_decision)
    return normalized(result, alert['alert_id'])
