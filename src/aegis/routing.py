"""The router: policy, then rules, then a model with thresholds, then a person (Chapter 9)."""
from __future__ import annotations

import re
from typing import Literal

from pydantic import Field

from .contracts import Contract
from .sources import fetch_csv

KNOWN_RULES = {"AUTH-BRUTE-01", "AUTH-SPRAY-02", "AUTH-MFA-03"}
INCIDENT_ID = re.compile(r"\bALT-[A-Z0-9-]+\b")


class Message(Contract):
    message_id: str
    source: str
    channel: str
    rule_id: str = ""
    form_id: str = ""
    user_id: str = ""
    text: str = Field(max_length=2000)


class RouteDecision(Contract):
    route: Literal["triage", "intake", "reporting", "analyst", "none"]
    reason: Literal["policy", "rule", "model", "low_confidence", "ambiguous"]
    scores: dict[str, float] = {}


RULES = [
    (lambda m: m.source == "siem" and m.rule_id in KNOWN_RULES, "triage"),
    (lambda m: m.source == "helpdesk_form", "intake"),
    (lambda m: m.channel == "analysts" and INCIDENT_ID.search(m.text), "reporting"),
]


def route_by_rules(msg: Message) -> str | None:
    for matches, destination in RULES:
        if matches(msg):
            return destination
    return None


def cosine(a, b) -> float:
    na, nb = sum(x * x for x in a) ** 0.5, sum(x * x for x in b) ** 0.5
    return sum(x * y for x, y in zip(a, b)) / ((na * nb) or 1.0)


class Router:
    def __init__(self, embed, protected_users: set[str], threshold: float = 0.72, margin: float = 0.10):
        self.embed, self.protected_users = embed, protected_users
        self.threshold, self.margin, self.log = threshold, margin, []
        examples = fetch_csv("route_examples.csv", {"route", "text"})
        self.examples = list(zip([e["route"] for e in examples],
                                 embed([e["text"] for e in examples], "search_document")))

    def severity_override(self, msg: Message) -> str | None:
        return "analyst" if msg.source == "siem" and msg.user_id in self.protected_users else None

    def scores(self, text: str) -> dict[str, float]:
        vector = self.embed([text], "search_query")[0]
        out: dict[str, float] = {}
        for route, ex in self.examples:
            out[route] = max(out.get(route, -1.0), round(cosine(vector, ex), 3))
        return out

    def by_model(self, msg: Message, scores=None) -> RouteDecision:
        scores = scores or self.scores(msg.text)
        (top, s1), (_, s2) = sorted(scores.items(), key=lambda kv: -kv[1])[:2]
        if s1 < self.threshold:
            return RouteDecision(route="analyst", reason="low_confidence", scores=scores)
        if s1 - s2 < self.margin:
            return RouteDecision(route="analyst", reason="ambiguous", scores=scores)
        return RouteDecision(route=top, reason="model", scores=scores)

    def tune(self, labeled: list[tuple[Message, str]]) -> dict:
        """Pick the thresholds that automate the most with zero misroutes on the labeled set."""
        cached = {m.message_id: self.scores(m.text) for m, _ in labeled}
        best = None
        for t in range(10, 96, 2):
            for g in range(0, 31, 2):
                self.threshold, self.margin = t / 100, g / 100
                decided = [(self.by_model(m, cached[m.message_id]), label) for m, label in labeled]
                auto = [(d, label) for d, label in decided if d.reason == "model"]
                row = {"threshold": t / 100, "margin": g / 100, "automated": len(auto),
                       "misroutes": sum(d.route != label for d, label in auto)}
                if row["misroutes"] == 0 and (best is None or row["automated"] > best["automated"]):
                    best = row
        self.threshold, self.margin = best["threshold"], best["margin"]
        return best

    def route(self, msg: Message) -> RouteDecision:
        if (dest := self.severity_override(msg)):
            decision = RouteDecision(route=dest, reason="policy")
        elif (dest := route_by_rules(msg)):
            decision = RouteDecision(route=dest, reason="rule")
        else:
            decision = self.by_model(msg)
        self.log.append({"message_id": msg.message_id, **decision.model_dump()})
        return decision
