---
doc_id: PB-IMPOSSIBLE-TRAVEL
title: Impossible Travel Playbook
doc_type: playbook
collection: policies
version: v1
status: APPROVED
scope: training-org
owner: security-operations
effective: 2025-08-01
supersedes: 
classification: internal
readers: [investigation, analyst]
---

# Impossible Travel Playbook

## 1. When this applies

An impossible-travel alert fires when two sign-ins occur farther apart than travel time allows.

## 2. Investigate

For an impossible-travel alert, compare the sign-in country with approved travel exceptions and the user's managed devices.

## 3. Known causes

VPN exit nodes and cloud proxies can make a legitimate sign-in appear in another country. Check the source IP against the IP reputation data before escalating.

## 4. Decide

Close only when both sign-ins are explained. Otherwise escalate under the suspicious sign-in playbook, PB-SUSPICIOUS-LOGIN.
