---
name: investigate-suspicious-login
description: Close the evidence gaps Triage named for a suspicious-login incident and propose a finding. Use when Triage returns NEEDS_INVESTIGATION for an authentication alert.
license: Apache-2.0
metadata:
  aegis-alert-types: multiple_login_attempts
  version: "1.2"
  owner: soc-incident-response
---
# Investigate a suspicious login

## Before you start
Read Triage's decision from the incident record. Its missing_evidence list is your work list.
Do not repeat ip_lookup or login_history; their results are already in the record.

## Procedure
1. Call get_user_context. Note the user's usual country and registered devices.
2. Call search_auth_logs. Compare the alert's device and country with the past 30 days of activity.
3. Call recall_incidents. Note any earlier incident for the same account or IP and its review status.
4. Before recommending CLOSE or ESCALATE, call retrieve_playbook with a one-sentence description of the situation. Cite at least one chunk_id in evidence_ids. If nothing relevant comes back, or the lookup fails, say so and escalate.
5. If the account is compromised or the IP is malicious, call find_connected on the source IP. Include the connected accounts in your reason and cite their evidence IDs; never act on them.
6. For each item in missing_evidence, record whether it is now answered and which observation answers it.

## Deciding
- ESCALATE when the device is unregistered and the activity breaks the user's usual pattern (new country, a burst of failures, or both).
- CLOSE only when a registered device and the user's usual country explain the alert.
- NEEDS_INVESTIGATION when evidence is still incomplete; keep the unanswered items in missing_evidence for a human analyst.

## Cautions
- A recalled incident is context, not proof. An UNREVIEWED prior finding never decides the outcome by itself.
- Cite an observation ID for every claim.
- Never propose a response action; that belongs to Remediation.
