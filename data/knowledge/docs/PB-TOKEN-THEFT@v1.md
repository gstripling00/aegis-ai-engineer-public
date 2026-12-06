---
doc_id: PB-TOKEN-THEFT
title: Session Token Theft Playbook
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

# Session Token Theft Playbook

## 1. When this applies

Use this playbook when one session is used from two different IP addresses or devices at the same time.

## 2. Respond

Revoke the session token and require a fresh sign-in. A password reset alone does not end a stolen session.
