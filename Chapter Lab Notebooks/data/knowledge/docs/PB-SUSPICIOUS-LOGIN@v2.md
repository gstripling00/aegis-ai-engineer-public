---
doc_id: PB-SUSPICIOUS-LOGIN
title: Suspicious Sign-In Playbook
doc_type: playbook
collection: policies
version: v2
status: APPROVED
scope: training-org
owner: security-operations
effective: 2026-01-20
supersedes: v1
classification: internal
readers: [investigation, analyst]
---

# Suspicious Sign-In Playbook

## 1. When this applies

Use this playbook for sign-ins from a new country, an unknown device, or an IP address with a poor reputation.

## 2. Gather evidence

Collect the user's recent authentication events, usual country, registered devices, and any open travel exception.

## 3. Close

Close the alert when an approved travel exception and a managed device explain the sign-in.

## 4. Escalate

Escalate when the device is unknown and no approved exception exists, or when the source IP has a malicious reputation.

## 5. Finance users

For finance users, also follow PB-FINANCE-HIGH-RISK-LOGIN.
