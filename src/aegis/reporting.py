"""The Reporting agent and the disclosure boundary (Chapter 9).

Each audience gets a view built from an allowlist before generation, and every draft is
checked after generation for identifiers its view doesn't contain.
"""
from __future__ import annotations

import json
import re

from pydantic import Field

from .contracts import Contract


class DisclosureError(ValueError):
    pass


class Draft(Contract):
    text: str = Field(max_length=3000)
    evidence_ids: list[str] = []


VIEWS = {
    "analyst": {"incident", "decision", "evidence", "blast_radius", "plan", "actions", "approval"},
    "user": {"incident_id", "own_account_actions", "next_steps"},
}
PLAIN = {"revoke_sessions": "we signed you out of every session",
         "require_password_reset": "you'll be asked to set a new password at your next sign-in"}
IDENTIFIERS = re.compile(r"userid\d+|(?:\d{1,3}\.){3}\d{1,3}|unknown-\d+|laptop-\d+|obs-[0-9a-f]+")


def public_fields(record: dict, user_id: str) -> dict:
    own = [a for a in record["actions"] if a["target"] == f"user:{user_id}" and a["status"] == "DONE"]
    return {**record, "incident_id": record["incident"]["incident_id"],
            "own_account_actions": [PLAIN[a["action"]] for a in own if a["action"] in PLAIN],
            "next_steps": ["Set a new password when asked.", "Report any sign-in prompt you didn't start."]}


def audience_view(record: dict, audience: str, user_id: str) -> dict:
    view = {k: v for k, v in public_fields(record, user_id).items() if k in VIEWS[audience]}
    view["audience"] = audience
    return view


def identifiers_in(view: dict) -> set[str]:
    return set(IDENTIFIERS.findall(json.dumps(view)))


def check_disclosure(draft: str, view: dict) -> None:
    leaked = set(IDENTIFIERS.findall(draft)) - identifiers_in(view)
    if leaked:
        raise DisclosureError(f"Draft mentions {sorted(leaked)}")


def check_report_citations(draft: Draft, record: dict) -> None:
    unknown = [e for e in draft.evidence_ids if e not in set(record["evidence"])]
    if unknown:
        raise ValueError(f"Unknown citations: {unknown}")


def template_draft(view: dict) -> Draft:
    """Reviewed templates: the offline writer, and the fallback when a model is down."""
    if view["audience"] == "user":
        steps = "; ".join(view["own_account_actions"]) or "no changes were needed on your account"
        return Draft(text=f"Security notice for incident {view['incident_id']}: we saw sign-in attempts on your account "
                          f"that weren't yours. To protect you, {steps}. Next: " + " ".join(view["next_steps"]))
    dec = view["decision"]
    final = dec.get("investigation", dec.get("triage", {}))
    done = ", ".join(f"{a['action']} {a['target']} ({a['status']})" for a in view["actions"]) or "none"
    blast = view.get("blast_radius") or {}
    connected = ", ".join(c["entity"] for c in blast.get("connected", []) if c["hops"] == 1) or "none"
    cite = view["evidence"][:4]
    return Draft(text=(f"{view['incident']['incident_id']}: final decision {final.get('status', '-')} "
                       f"(Triage {dec.get('triage', {}).get('status', '-')}). {final.get('reason', '')} "
                       f"Connected accounts: {connected}. Actions: {done}. "
                       f"Approved by {(view.get('approval') or {}).get('by', 'no one')}. "
                       f"Left to do: review the watch list. Evidence: {', '.join(cite)}."), evidence_ids=cite)


def write_report(model, view: dict) -> Draft:
    if hasattr(model, "chat"):
        return Draft.model_validate(model.chat(
            f"Write a short incident message for the {view['audience']}. Use only the fields given. "
            "List the observation IDs you relied on in evidence_ids.", json.dumps(view), Draft))
    return template_draft(view)


def recipients_for(record: dict) -> list[tuple[str, str]]:
    affected = sorted({a["target"].split(":", 1)[1] for a in record["actions"]
                       if a["target"].startswith("user:") and a["status"] == "DONE"})
    return [("analyst", "")] + [("user", u) for u in affected]
