"""Aegis, the SOC agent built across The Agentic AI Engineer's Handbook.

Version 0.1 was Part I, promoted from notebooks/part1_one_agent.ipynb at the end of
Chapter 7: Triage and Investigation over one shared incident record, with governed
instructions and skills, memory, retrieval, and the help-desk intake. Part II's
notebook installs this release instead of re-running Part I.

    contracts   the records every boundary passes (Ch 1, 5, 7)
    sources     evidence and config over HTTPS (Ch 2, 3)
    config      approved instructions and skills (Ch 3 to 7)
    tools       evidence tools with field checks (Ch 2, 3, 5)
    checks      scope, citations, claim trust, the final check (Ch 5 to 7)
    store       working state, history, memory, knowledge (Ch 5)
    retrieval   chunks, FTS5, sqlite-vec, hybrid search (Ch 6)
    models      OllamaModel and ScriptedModel behind one seam (Ch 2, 5)
    harness     context budget, bounded loop, handoff (Ch 2, 4, 5)
    intake      slots, quotes, questions, pauses (Ch 7)
    workflow    Aegis: the two agents wired together

Version 0.2 adds Part II (Chapters 8 and 9):

    graph        edges from records, recursive walks, blast radius (Ch 8)
    remediation  plans, policy, approvals, the MCP executor (Ch 8)
    servers      the identity team's remediation MCP server (Ch 8)
    routing      policy, rules, semantic routing with thresholds (Ch 9)
    reporting    audience views and the disclosure check (Ch 9)
    discovery    tool diffs and signed Agent Cards (Ch 9)
    team         AegisTeam: four agents behind one router, in one graph

Version 0.3 adds Part III (Chapters 10 and 11):

    evaluation   golden cases, per-class scores, the release gate, runners (Ch 10, 13)
    security     explainable blocks, OPA, identities and tokens, the audit chain, containment (Ch 11)
    telemetry    content-free traces and release-labeled metrics (Ch 10, 12)
"""
from .contracts import Access, Alert, Decision, Incident, Observation, Proposal, State
from .workflow import Aegis

__version__ = "0.3.0"
__all__ = ["Aegis", "Access", "Alert", "Decision", "Incident", "Observation", "Proposal", "State"]
