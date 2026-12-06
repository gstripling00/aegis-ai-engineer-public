---
doc_id: RB-REVOKE-SESSIONS
title: Revoke Sessions and Tokens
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

# Revoke Sessions and Tokens

## 1. When to use

Use this runbook when a session or token may be stolen, even if the password is still safe.

## 2. Steps

Revoke the user's sessions at the identity provider and in each connected application that keeps its own sessions.

## 3. Verify

Confirm no session for the user remains active ten minutes after revocation.
