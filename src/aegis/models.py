"""Models behind one seam: model(instructions, context) -> Proposal-shaped dict (Chapters 2 and 5).

OllamaModel calls a local Ollama chat model with the Proposal schema as its response format.
ScriptedModel follows the agents' skills without a language model, so every lab and test
runs offline with repeatable results. The harness validates both the same way.
"""
from __future__ import annotations

import json
import os
import urllib.request

from .contracts import Proposal

DEFAULT_MODEL = os.environ.get("AEGIS_MODEL", "gemma4:e4b")
OPTIONS = {"temperature": 0, "seed": 20260917, "num_ctx": 16_384, "num_predict": 512}   # Chapter 4


def ollama_url() -> str:
    return os.environ.get("OLLAMA_URL", "http://localhost:11434")


def ollama_has(model_name: str, url: str | None = None) -> bool:
    try:
        with urllib.request.urlopen(f"{url or ollama_url()}/api/tags", timeout=3) as resp:
            return any(m["name"].startswith(model_name) for m in json.load(resp)["models"])
    except Exception:
        return False


class OllamaModel:
    def __init__(self, name: str = DEFAULT_MODEL, options: dict = OPTIONS, url: str | None = None,
                 timeout: float = 120, schema=Proposal):
        self.name, self.options, self.url, self.timeout, self.schema = name, options, url, timeout, schema

    def chat(self, system: str, user: str, schema) -> dict:
        body = json.dumps({"model": self.name, "stream": False, "format": schema.model_json_schema(),
                           "options": self.options,
                           "messages": [{"role": "system", "content": system},
                                        {"role": "user", "content": user}]}).encode()
        req = urllib.request.Request(f"{self.url or ollama_url()}/api/chat", data=body,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(json.load(resp)["message"]["content"])

    def __call__(self, instructions: str, context: dict) -> dict:
        return self.chat(instructions, json.dumps(context), self.schema)


class ScriptedModel:
    """Follows Triage's and Investigation's skills step by step, without a language model."""
    name = "scripted"
    INVESTIGATION_ORDER = ("get_user_context", "search_auth_logs", "recall_incidents", "retrieve_playbook")

    def order(self, context) -> tuple:
        """Investigation's skill order, then any tool a later skill version adds, in name order."""
        rest = sorted(set(context["available_tools"]) - set(self.INVESTIGATION_ORDER))
        return self.INVESTIGATION_ORDER + tuple(rest)

    def __call__(self, instructions: str, context: dict) -> dict:
        obs = {o["tool"]: o for o in context["observations"]}
        order = (("ip_lookup", "login_history") if context["agent"] == "triage" else self.order(context))
        for tool in order:
            if tool in context["available_tools"] and tool not in obs:
                return {"action": "CALL_TOOL", "tool": tool, "decision": None}
        decide = self.triage if context["agent"] == "triage" else self.investigate
        return {"action": "FINAL", "tool": None, "decision": decide(context, obs)}

    @staticmethod
    def final(context, status, risk, reason, cite, missing=()):
        return {"alert_id": context["alert"]["alert_id"], "status": status, "risk_level": risk,
                "reason": reason, "missing_evidence": list(missing), "evidence_ids": cite}

    def triage(self, context, obs):
        alert = context["alert"]
        ip = obs["ip_lookup"]["content"]["records"]
        reputation = ip[0]["reputation"] if ip else "UNKNOWN"
        from_ip = [r for r in obs["login_history"]["content"]["records"] if r["source_ip"] == alert["source_ip"]]
        cite = [obs[t]["observation_id"] for t in ("ip_lookup", "login_history")]
        intake = obs.get("intake")
        values = {k: v["value"] for k, v in intake["content"].items()} if intake else {}
        if intake:
            cite.append(intake["observation_id"])
        if values.get("user_initiated") == "no" and reputation in ("MALICIOUS", "SUSPICIOUS"):
            return self.final(context, "ESCALATE", "HIGH", "The user says they didn't start the sign-in, "
                              f"the prompt was denied, and the IP is {reputation}.", cite)
        if reputation == "MALICIOUS" and any(r["outcome"] == "SUCCESS" and r["new_device"] == "true"
                                             for r in from_ip):
            return self.final(context, "ESCALATE", "HIGH", "Failures, then a success on a new device, "
                              "from an IP with a malicious reputation.", cite)
        if reputation == "TRUSTED" and from_ip and not intake and all(
                r["outcome"] == "SUCCESS" and r["new_device"] == "false" for r in from_ip):
            return self.final(context, "CLOSE", "LOW", "Successful sign-ins from a trusted IP on the "
                              "user's usual managed device.", cite)
        note = " The user's answer is a claim and was not verified." if intake else ""
        return self.final(context, "NEEDS_INVESTIGATION", "MEDIUM", f"IP reputation {reputation}; the sign-in "
                          "log alone can't show whether the device and country are normal for this user." + note,
                          cite, ["device_registration", "usual_country", "prior_incidents"])

    def investigate(self, context, obs):
        user = obs["get_user_context"]["content"]
        seen = obs["search_auth_logs"]["content"]["from_alert_ip"]
        recalled = obs["recall_incidents"]["content"]["records"]
        unregistered = sorted(set(seen["devices"]) - set(user.get("registered_devices", [])))
        new_country = sorted(c for c in seen["countries"] if c != user.get("usual_country"))
        cite = [o["observation_id"] for o in context["observations"]]
        note = (f" {len(recalled)} earlier incident(s) for this account or IP, UNREVIEWED, noted as context "
                "only." if recalled else "")
        found = obs.get("retrieve_playbook", {}).get("content")
        if found is not None:
            if found.get("status") != "OK" or not found.get("records"):
                return self.final(context, "ESCALATE", "HIGH", "Playbook lookup returned nothing; escalating "
                                  "per the skill." + note, cite)
            cite.append(found["records"][0]["chunk_id"])
            note += f" Policy {found['records'][0]['chunk_id']} applies."
        if unregistered and (new_country or seen["failed"] >= 2):
            return self.final(context, "ESCALATE", "HIGH",
                              f"Device {', '.join(unregistered)} is not registered to the user, and the activity "
                              f"breaks the usual pattern (countries {seen['countries']}, usual "
                              f"{user.get('usual_country')}; failed sign-ins from this IP: {seen['failed']})." + note,
                              cite)
        if not unregistered and not new_country:
            return self.final(context, "CLOSE", "LOW", "A registered device in the user's usual country "
                              "explains the alert." + note, cite)
        return self.final(context, "NEEDS_INVESTIGATION", "MEDIUM", "The evidence is mixed; an analyst should "
                          "confirm." + note, cite, ["analyst_confirmation"])
