"""Discovery: notice change in tools and agents; adopt only what people approved (Chapter 9)."""
from __future__ import annotations

import base64
import json
import urllib.request

from .contracts import Contract
from .remediation import tool_hash
from .sources import evidence_url, fetch_text


class ToolDiff(Contract):
    new: list[str]
    removed: list[str]
    changed: list[str]


class NoApprovedAgent(LookupError):
    pass


class AgentMismatch(ValueError):
    pass


async def check_tools(client, server: str, approved: dict) -> ToolDiff:
    offered = {t.name: tool_hash(t) for t in await client.get_tools(server_name=server)}
    return ToolDiff(new=sorted(offered.keys() - approved.keys()), removed=sorted(approved.keys() - offered.keys()),
                    changed=sorted(n for n in offered.keys() & approved.keys() if offered[n] != approved[n]))


def registry() -> dict:
    return json.loads(fetch_text("agent_registry.json"))


def verify_signature(card: dict, public_key_b64: str) -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    body = {k: v for k, v in card.items() if k != "signatures"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64)).verify(
            base64.b64decode(card["signatures"][0]["signature"]), canonical)
    except (InvalidSignature, KeyError, IndexError) as err:
        raise AgentMismatch("Agent Card signature does not verify") from err


def find_agent(skill: str, base_url: str | None = None) -> dict:
    entry = registry().get(skill)
    if entry is None:
        raise NoApprovedAgent(skill)
    with urllib.request.urlopen(f"{evidence_url()}/{base_url or entry['base_url']}/.well-known/agent-card.json",
                                timeout=10) as resp:
        card = json.load(resp)
    verify_signature(card, entry["public_key"])
    if skill not in {s["id"] for s in card["skills"]}:
        raise AgentMismatch(f"{entry['name']} doesn't offer {skill}")
    return card
