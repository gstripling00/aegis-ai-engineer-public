---
doc_id: RB-DISABLE-ACCOUNT
title: Disable a User Account
doc_type: runbook
collection: policies
version: v1
status: APPROVED
scope: training-org
owner: identity-team
effective: 2026-01-15
supersedes: 
classification: internal
readers: [remediation, analyst]
---

# Disable a User Account

## 1. When to use

Use this runbook to contain a compromised account after the incident lead approves containment.

## 2. Steps

Disable sign-in at the identity provider, revoke all refresh tokens and sessions, and record the action ID in the incident record.

## 3. Roll back

Re-enable the account only after the user re-enrolls MFA with the service desk. Record who approved the rollback.
