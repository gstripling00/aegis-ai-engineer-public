#!/usr/bin/env python3
"""Build Part II's lab data: the mailbox (Ch 9), route examples (Ch 9), and a signed Agent Card (Ch 9).

Usage: python3 make_part2_data.py <repo root>

data/mailbox.csv           40 incoming messages with the route a person chose for each
data/route_examples.csv    labeled examples the semantic router compares against
data/agents/...            an A2A Agent Card for the endpoint team's agent, signed with Ed25519
config/agent_registry.json the approved-agent registry: base URL and public key per agent
All data is synthetic. The signing key is generated here and discarded; only the public key is kept.
"""
import base64
import csv
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

repo = Path(sys.argv[1])
H = ["message_id", "source", "channel", "rule_id", "form_id", "user_id", "text", "label"]
M = []
def add(source, channel, rule_id, form_id, user_id, text, label):
    M.append(dict(zip(H, [f"MSG-{len(M) + 1:03d}", source, channel, rule_id, form_id, user_id, text, label])))

# Detection alerts: structured, routed by rules (one involves a protected admin account)
for user, ip, rule in [("userid118", "198.51.100.4", "AUTH-BRUTE-01"), ("userid123", "198.51.100.4", "AUTH-BRUTE-01"),
                       ("userid126", "198.51.100.16", "AUTH-SPRAY-02"), ("userid122", "203.0.113.128", "AUTH-MFA-03"),
                       ("userid124", "203.0.113.212", "AUTH-MFA-03"), ("userid121", "203.0.113.240", "AUTH-SPRAY-02")]:
    add("siem", "alerts", rule, "", user, f"{rule}: repeated failed sign-ins for {user} from {ip}", "triage")
add("siem", "alerts", "AUTH-BRUTE-01", "", "userid131", "AUTH-BRUTE-01: repeated failed sign-ins for userid131 from 198.51.100.4", "analyst")
add("siem", "alerts", "NET-SCAN-09", "", "", "NET-SCAN-09: port scan against the build servers", "none")
# Help-desk forms: routed by form ID
for user, text in [("userid122", "Got a phone prompt to approve a sign-in I didn't ask for."),
                   ("userid119", "Strange sign-in approval request on my phone this morning."),
                   ("userid124", "I keep getting MFA prompts I didn't start."),
                   ("userid105", "Is this login prompt legit? I didn't request it."),
                   ("userid110", "Locked out after a weird verification text."),
                   ("userid103", "Someone tried to log in as me, I think.")]:
    add("helpdesk_form", "helpdesk", "", "FORM-MFA", user, text, "intake")
# Analyst channel: status requests that name an incident
for text in ["Where are we on ALT-1003?", "Status of ALT-1003 please", "Can I get the summary for ALT-1004?",
             "Has ALT-1003 been contained yet?", "Post the latest on ALT-1005", "Any update on ALT-1003 remediation?"]:
    add("chat", "analysts", "", "", "", text, "reporting")
# Shared mailbox: free text, routed by the model with thresholds
free = [
    ("Our firewall shows many failed logins for a finance account from an unknown address", "triage"),
    ("Repeated failed login attempts on a user account from a foreign address overnight", "triage"),
    ("Brute force pattern: dozens of failed sign-ins then one success on a sales account", "triage"),
    ("Credential stuffing alert forwarded from the partner SOC for one of our accounts", "triage"),
    ("Failed logins spiking on a shared mailbox account from a hosting provider address", "triage"),
    ("I got a weird text asking me to approve a login I did not start", "intake"),
    ("My phone keeps asking me to approve a sign-in, I did not do anything", "intake"),
    ("Someone may have my password, I got an approval prompt at night", "intake"),
    ("I clicked a link in an email and typed my password, now I get login prompts", "intake"),
    ("Can you send me the incident summary for the finance account?", "reporting"),
    ("Please share the incident report for last night's account takeover", "reporting"),
    ("What is the status of the incident on the sales account?", "reporting"),
    ("Lunch menu for the all-hands on Friday", "none"),
    ("Reminder: benefits enrollment closes next week", "none"),
    ("Newsletter: ten productivity tips for remote teams", "none"),
    ("The parking garage will be closed for cleaning on Saturday", "none"),
    ("Question about login", "analyst"),
    ("Please look at this account", "analyst"),
    ("Something happened with my account and the report from yesterday", "analyst"),
    ("Approve the incident summary for the login on my account", "analyst"),
]
for text, label in free:
    add("email", "shared_mailbox", "", "", "", text, label)
assert len(M) == 40

EXAMPLES = [
    ("triage", "Many failed login attempts on an account from an unknown IP address"),
    ("triage", "Brute force: failed sign-ins followed by a successful login"),
    ("triage", "Password spraying against several user accounts from one address"),
    ("triage", "Suspicious failed logins detected on a user account overnight"),
    ("triage", "Credential stuffing alert for a corporate account"),
    ("intake", "I got a prompt on my phone to approve a sign-in I did not start"),
    ("intake", "I received an MFA approval request I did not ask for"),
    ("intake", "Someone is trying to log in as me, I keep getting approval prompts"),
    ("intake", "I typed my password into a link from an email and now see login prompts"),
    ("intake", "A weird text asked me to approve a login"),
    ("reporting", "Send me the incident summary"),
    ("reporting", "What is the status of the incident?"),
    ("reporting", "Please share the incident report for the account takeover"),
    ("reporting", "Has the incident been contained yet? I need the report"),
    ("reporting", "Give me an update on the incident for the finance team"),
    ("none", "Lunch menu and office announcements"),
    ("none", "Benefits enrollment reminder for employees"),
    ("none", "Company newsletter with tips for teams"),
    ("none", "Facilities notice: the building is closed on the weekend"),
    ("none", "Social event invitation for Friday"),
]

def write(path, header, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=header, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)

write(repo / "data" / "mailbox.csv", H, M)
write(repo / "data" / "route_examples.csv", ["route", "text"], [{"route": r, "text": t} for r, t in EXAMPLES])

# A2A Agent Card for the endpoint team's isolation agent, signed over its canonical JSON
key = Ed25519PrivateKey.generate()
card = {"name": "endpoint-isolation", "description": "Isolates a managed device from the network on request.",
        "url": "https://endpoint.example.internal/a2a", "version": "1.0.0",
        "skills": [{"id": "isolate_device", "name": "Isolate a device",
                    "description": "Network-isolate one managed device by device ID."}],
        "securitySchemes": {"oauth2": {"type": "oauth2"}}}
canonical = json.dumps(card, sort_keys=True, separators=(",", ":")).encode()
signed = {**card, "signatures": [{"alg": "EdDSA", "signature": base64.b64encode(key.sign(canonical)).decode()}]}
card_dir = repo / "data" / "agents" / "endpoint-isolation" / ".well-known"
card_dir.mkdir(parents=True, exist_ok=True)
(card_dir / "agent-card.json").write_text(json.dumps(signed, indent=2) + "\n")
tampered = {**signed, "skills": signed["skills"] + [{"id": "disable_account", "name": "Disable an account",
                                                    "description": "Disable any user account."}]}
tampered_dir = repo / "data" / "agents" / "endpoint-isolation-tampered" / ".well-known"
tampered_dir.mkdir(parents=True, exist_ok=True)
(tampered_dir / "agent-card.json").write_text(json.dumps(tampered, indent=2) + "\n")
public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
registry = {"isolate_device": {"name": "endpoint-isolation", "owner": "endpoint-engineering",
                               "base_url": "agents/endpoint-isolation",
                               "public_key": base64.b64encode(public).decode()}}
(repo / "config" / "agent_registry.json").write_text(json.dumps(registry, indent=2) + "\n")
print(f"mailbox.csv: {len(M)} | route_examples.csv: {len(EXAMPLES)} | agent card signed")
