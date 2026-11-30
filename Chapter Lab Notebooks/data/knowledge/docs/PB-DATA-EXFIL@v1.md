---
doc_id: PB-DATA-EXFIL
title: Suspected Data Exfiltration Playbook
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

# Suspected Data Exfiltration Playbook

## 1. Signals

Large downloads from file shares, uploads to personal cloud storage, or new external sharing links.

## 2. Investigate

Compare the volume with the user's normal activity for the last 30 days.

## 3. Respond

Suspend external sharing for the account and notify the incident lead.
