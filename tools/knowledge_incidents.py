"""Synthetic closed incidents for the incident collection (Chapter 6).

In production, an incident is indexed the moment it closes, from the validated decision the
Chapter 5 memory gate promoted. This file backfills a history so similar-incident search has
something to find. Users appear only as user IDs; IPs come from documentation ranges.
"""

def inc(alert_id, user, ip, days_ago, status, risk, reason, state="CLOSED", scope="training-org"):
    return {"alert_id": alert_id, "scope": scope, "user_id": user, "source_ip": ip, "days_ago": days_ago,
            "agent": "investigation", "state": state, "status": status, "risk_level": risk, "reason": reason}


INCIDENTS = [
    inc("ALT-0901", "userid204", "203.0.113.17", 12, "ESCALATE", "HIGH",
        "Finance user signed in from a new country on an unknown device with no travel exception. "
        "Step-up verification failed; escalated under the finance high-risk login procedure."),
    inc("ALT-0894", "userid131", "198.51.100.23", 19, "CLOSE", "LOW",
        "Sign-in from a new country explained by an approved travel exception and a managed laptop."),
    inc("ALT-0887", "userid204", "203.0.113.17", 26, "ESCALATE", "HIGH",
        "Burst of MFA push prompts outside business hours, one approval, then a sign-in from a residential proxy. "
        "Treated as MFA fatigue; sessions revoked."),
    inc("ALT-0880", "userid377", "192.0.2.88", 31, "ESCALATE", "MEDIUM",
        "Password spray from a cloud hosting range: two attempts per account across many accounts. "
        "One success on this account; password reset."),
    inc("ALT-0873", "userid152", "198.51.100.61", 37, "CLOSE", "LOW",
        "Impossible travel caused by the corporate VPN exit node; both sign-ins from the same managed device."),
    inc("ALT-0866", "userid290", "203.0.113.45", 44, "ESCALATE", "HIGH",
        "Session used from a hosting provider IP minutes after a normal sign-in, with no new MFA prompt. "
        "Suspected cookie theft by a phishing proxy; session revoked."),
    inc("ALT-0859", "userid118", "198.51.100.4", 50, "ESCALATE", "MEDIUM",
        "New inbox rule forwarding invoice emails to an external address after a password reset. "
        "Account takeover suspected; rule removed and account disabled pending MFA re-enrollment."),
    inc("ALT-0852", "userid305", "192.0.2.14", 55, "CLOSE", "LOW",
        "Repeated failed sign-ins from the user's own home IP after a password change; user confirmed."),
    inc("ALT-0845", "userid211", "203.0.113.90", 61, "ESCALATE", "HIGH",
        "Sign-in attempt to a dormant account with no successful sign-in in 74 days. Sponsor confirmed the "
        "account was no longer needed; kept disabled."),
    inc("ALT-0838", "userid166", "198.51.100.77", 66, "ESCALATE", "HIGH",
        "Administrator account signed in from a new country without an approved exception; privileged "
        "session ended and role access suspended."),
    inc("ALT-0831", "userid240", "192.0.2.51", 72, "CLOSE", "LOW",
        "Contractor signed in through the vendor portal from a new country with sponsor approval recorded."),
    inc("ALT-0824", "userid204", "203.0.113.17", 78, "ESCALATE", "HIGH",
        "Finance user's payment approval attempted from an unknown device abroad; payments paused and "
        "user verified by phone on file."),
    inc("ALT-0817", "userid399", "198.51.100.12", 83, "CLOSE", "LOW",
        "Credential stuffing attempts failed against an account with a security key; no success."),
    inc("ALT-0810", "userid188", "203.0.113.66", 86, "ESCALATE", "MEDIUM",
        "Large downloads from a file share to a personal cloud folder, far above the user's normal volume."),
    # retention, state, and scope traps
    inc("ALT-0790", "userid204", "203.0.113.17", 120, "ESCALATE", "HIGH",
        "Older finance new-country incident beyond the 90-day retention window."),
    inc("ALT-0905", "userid321", "192.0.2.200", 2, "ESCALATE", "HIGH",
        "Still open: investigation not finished.", state="OPEN"),
    inc("ALT-0899", "userid501", "203.0.113.5", 15, "CLOSE", "LOW",
        "Another organization's incident about a finance user abroad.", scope="other-org"),
]
