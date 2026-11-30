---
doc_id: PB-CREDENTIAL-STUFFING
title: Credential Stuffing Playbook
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

# Credential Stuffing Playbook

## 1. When this applies

Credential stuffing uses username and password pairs leaked from other sites, usually many sources and many accounts.

## 2. Investigate

Check affected accounts against breach lists and look for successful sign-ins without a second factor.

## 3. Respond

Force password resets for matched accounts and confirm each one has MFA enrolled.
