---
doc_id: PB-PASSWORD-SPRAY
title: Password Spray Playbook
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

# Password Spray Playbook

## 1. When this applies

A password spray is a few password attempts against many accounts from the same source.

## 2. Investigate

Group failed sign-ins by source IP over the last hour, and list any account where a success followed the failures.

## 3. Respond

Block the source IP at the identity provider, and reset passwords for any account with a successful sign-in from it.
