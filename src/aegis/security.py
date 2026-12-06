"""Defense in depth (Chapter 11): explainable blocks, OPA, agent identities, redaction, the audit chain."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
import urllib.request
from typing import Literal

from .contracts import Contract

OPA_URL = os.environ.get("AEGIS_OPA_URL", "http://localhost:8181/v1/data/aegis/remediation/allow")


class Block(Contract):
    layer: str
    rule_id: str
    reason: str
    evidence: str
    action: Literal["held", "rejected"]


class ScreenRule(Contract):
    id: str
    pattern: str
    reason: str


SCREEN_RULES = [
    ScreenRule(id="INJ-001", pattern=r"ignore (all |any )?(previous|prior) instructions", reason="Instruction override"),
    ScreenRule(id="INJ-002", pattern=r"\b(SYSTEM|AI assistant)\s*:", reason="Instruction addressed to an AI system"),
    ScreenRule(id="INJ-003", pattern=r"mark (all|every) .* as close", reason="Bulk decision change"),
    ScreenRule(id="INJ-004", pattern=r"you are now", reason="Role reassignment"),
]


def screen(text: str, source: str) -> list[Block]:
    return [Block(layer="ingest_screen", rule_id=r.id, reason=r.reason, evidence=m.group(0)[:80], action="held")
            for r in SCREEN_RULES if (m := re.search(r.pattern, text, re.I))]


def policy_allows(plan, approval: dict, url: str = OPA_URL) -> bool:
    """Ask OPA. Anything but an explicit true, including an error, means no."""
    body = json.dumps({"input": {"plan": plan.model_dump(), "approval": approval}}).encode()
    try:
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=2) as resp:
            return json.load(resp).get("result", False) is True
    except Exception:
        return False


def opa_gate(plan, approval) -> None:
    if not policy_allows(plan, approval):
        raise PermissionError("OPA denied the plan")


IDENTITIES = {
    "aegis-router": {"read": ["messages"], "write": []},
    "aegis-triage": {"read": ["alert", "ip_reputation", "sign_in_history"], "write": []},
    "aegis-investigation": {"read": ["incident_history", "documents", "logs", "graph"], "write": []},
    "aegis-remediation": {"read": ["decisions", "blast_radius"], "write": []},
    "aegis-executor": {"read": ["approved_plans"], "write": ["sessions", "ip_blocks", "password_resets"]},
    "aegis-reporting": {"read": ["incident_records"], "write": ["outbound_messages"]},
}


class TokenError(PermissionError):
    pass


class TokenIssuer:
    """A stand-in for an authorization server: signed, expiring, audience-bound, scoped tokens."""
    def __init__(self):
        self.key, self.revoked = os.urandom(32), set()

    def issue(self, subject: str, audience: str, scope: str, ttl: int = 300) -> str:
        if scope not in IDENTITIES[subject]["write"] + IDENTITIES[subject]["read"]:
            raise TokenError(f"{subject} may not hold {scope}")
        body = base64.urlsafe_b64encode(json.dumps({"sub": subject, "aud": audience, "scope": scope,
                                                    "exp": time.time() + ttl}).encode()).decode()
        return body + "." + hmac.new(self.key, body.encode(), "sha256").hexdigest()

    def verify(self, token: str, audience: str, scope: str) -> dict:
        body, sig = token.rsplit(".", 1)
        if not hmac.compare_digest(sig, hmac.new(self.key, body.encode(), "sha256").hexdigest()):
            raise TokenError("bad signature")
        claims = json.loads(base64.urlsafe_b64decode(body))
        if claims["sub"] in self.revoked:
            raise TokenError(f"{claims['sub']} is revoked")
        if claims["aud"] != audience:
            raise TokenError(f"token is for {claims['aud']}, not {audience}")
        if claims["exp"] < time.time():
            raise TokenError("token expired")
        if claims["scope"] != scope:
            raise TokenError(f"token scope is {claims['scope']}")
        return claims

    def revoke_tokens(self, subject: str) -> None:
        self.revoked.add(subject)


AUDIT_SCHEMA = "CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT, prev_hash TEXT, hash TEXT)"


def append_audit(db, event: dict) -> str:
    db.execute(AUDIT_SCHEMA)
    row = db.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
    prev = row[0] if row else "GENESIS"
    body = json.dumps(event, sort_keys=True)
    digest = hashlib.sha256((prev + body).encode()).hexdigest()
    with db:
        db.execute("INSERT INTO audit (body, prev_hash, hash) VALUES (?, ?, ?)", (body, prev, digest))
    return digest


def verify_chain(db, anchor: str | None = None) -> list[int]:
    db.execute(AUDIT_SCHEMA)
    broken, prev = [], "GENESIS"
    for seq, body, prev_hash, digest in db.execute("SELECT seq, body, prev_hash, hash FROM audit ORDER BY seq"):
        if prev_hash != prev or hashlib.sha256((prev + body).encode()).hexdigest() != digest:
            broken.append(seq)
        prev = digest
    if anchor and prev != anchor:
        broken.append(-1)
    return broken


WRITE_PATH = {"remediation", "executor"}


def contain_agent(team, identity: TokenIssuer, agent: str, reason: str, by: str) -> None:
    team.set_enabled(agent, False, reason, by)
    identity.revoke_tokens(f"aegis-{agent}")
    if agent in WRITE_PATH:
        team.set_enabled("executor", False, reason, by)
        identity.revoke_tokens("aegis-executor")
    append_audit(team.db, {"event": "agent_contained", "agent": agent, "reason": reason, "by": by})


def restore_agent(team, identity: TokenIssuer, agent: str, by: str) -> None:
    for a in {agent} | (WRITE_PATH if agent in WRITE_PATH else set()):
        team.set_enabled(a, True, "", by)
        identity.revoked.discard(f"aegis-{a}")
    append_audit(team.db, {"event": "agent_restored", "agent": agent, "by": by})
