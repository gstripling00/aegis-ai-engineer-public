"""Evidence tools (Chapters 2, 3, and 5).

Each tool reads one repository file, keeps only the fields the task needs, bounds the
rows it returns, and checks every value against its field rule before anyone reads it
(rule R4). Arguments are bound by the harness from the alert, never by a model.
"""
from __future__ import annotations

import re

from .sources import fetch_csv

MAX_ROWS = 20
IP = r"\d{1,3}(\.\d{1,3}){3}"
WHEN = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z"
FLAG = r"true|false"
FIELD_RULES = {
    "ip_address": IP, "source_ip": IP, "timestamp": WHEN, "last_seen": WHEN,
    "reputation": r"MALICIOUS|SUSPICIOUS|UNKNOWN|TRUSTED",
    "risk_score": r"\d{1,3}", "confidence_score": r"\d{1,3}", "abuse_reports": r"\d{1,6}",
    "threat_category": r"[A-Z_]{1,32}", "threat_types": r"[a-z_]{1,32}(;[a-z_]{1,32}){0,9}",
    "is_tor": FLAG, "is_proxy": FLAG, "is_hosting": FLAG,
    "device_managed": FLAG, "new_device": FLAG,
    "outcome": r"SUCCESS|FAILURE", "failure_reason": r"none|INVALID_CREDENTIALS|MFA_DENIED",
    "mfa_result": r"SUCCESS|DENIED|NOT_CHALLENGED", "device_id": r"[a-z0-9-]{1,40}",
    "country_code": r"[A-Z]{2}", "correlation_id": r"[a-z0-9-]{1,40}",
}
IP_FIELDS = ["ip_address", "reputation", "risk_score", "confidence_score", "threat_category",
             "threat_types", "last_seen", "is_tor", "is_proxy", "is_hosting", "abuse_reports"]
LOGIN_FIELDS = ["timestamp", "source_ip", "outcome", "failure_reason", "mfa_result",
                "device_id", "device_managed", "new_device", "country_code", "correlation_id"]
AUTH_FIELDS = {"user_id", "days_ago", "system", "device_id", "result", "country", "source_ip"}


def keep(row: dict, fields: list[str]) -> dict:
    return {f: row[f] for f in fields}


def screen_records(tool: str, records: list[dict]) -> list[dict]:
    """Every field declared, every value in its shape. The error names the field, never the value."""
    for i, record in enumerate(records):
        for name, value in record.items():
            rule = FIELD_RULES.get(name)
            if rule is None or not re.fullmatch(rule, str(value)):
                raise ValueError(f"{tool}: row {i} field {name} failed its check")
    return records


def ip_lookup(ip: str) -> dict:
    rows = [keep(r, IP_FIELDS) for r in fetch_csv("ip_reputation.csv", set(IP_FIELDS)) if r["ip_address"] == ip]
    return {"evidence_id": f"E-IP-{ip}", "records": screen_records("ip_lookup", rows[:MAX_ROWS])}


def login_history(user_id: str) -> dict:
    rows = [keep(r, LOGIN_FIELDS) for r in fetch_csv("login_history.csv", set(LOGIN_FIELDS) | {"user_id"})
            if r["user_id"] == user_id]
    rows.sort(key=lambda r: r["timestamp"], reverse=True)
    return {"evidence_id": f"E-LOGIN-{user_id}", "records": screen_records("login_history", rows[:MAX_ROWS])}


def get_user_context(user_id: str) -> dict:
    for row in fetch_csv("users.csv", {"user_id", "role", "usual_country", "devices"}):
        if row["user_id"] == user_id:
            return {"user_id": user_id, "role": row["role"], "usual_country": row["usual_country"],
                    "registered_devices": [d for d in row["devices"].split(";") if d]}
    return {"user_id": user_id, "found": False}


def search_auth_logs(user_id: str, source_ip: str, days: int = 30) -> dict:
    events = [r for r in fetch_csv("auth_events.csv", AUTH_FIELDS)
              if r["user_id"] == user_id and int(r["days_ago"]) <= days]
    from_ip = [r for r in events if r["source_ip"] == source_ip]

    def summary(rs):
        return {"events": len(rs), "failed": sum(r["result"] == "FAIL" for r in rs),
                "devices": sorted({r["device_id"] for r in rs}),
                "countries": sorted({r["country"] for r in rs})}

    return {"user_id": user_id, "days": days, "all": summary(events),
            "systems": sorted({r["system"] for r in events}),
            "from_alert_ip": {"source_ip": source_ip, **summary(from_ip)}}


EVIDENCE_TOOLS = {"ip_lookup": ip_lookup, "login_history": login_history,
                  "get_user_context": get_user_context, "search_auth_logs": search_auth_logs}
