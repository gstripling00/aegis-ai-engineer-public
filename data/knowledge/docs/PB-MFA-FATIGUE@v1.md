---
doc_id: PB-MFA-FATIGUE
title: MFA Fatigue Playbook
doc_type: playbook
collection: policies
version: v1
status: APPROVED
scope: training-org
owner: security-operations
effective: 2026-01-15
supersedes: 
classification: internal
readers: [investigation, analyst]
---

# MFA Fatigue Playbook

## 1. When this applies

Use this playbook when a user receives many authenticator prompts they did not start.

## 2. Investigate

Check whether any prompt was approved, and whether a successful sign-in followed from a new device or country.

## 3. Respond

If a prompt was approved, revoke the user's sessions and reset their password. Tell the user never to approve a prompt they did not start.
