---
doc_id: RB-BLOCK-IP
title: Block a Source IP Address
doc_type: runbook
collection: policies
version: v1
status: APPROVED
scope: training-org
owner: network-team
effective: 2026-01-15
supersedes: 
classification: internal
readers: [remediation, analyst]
---

# Block a Source IP Address

## 1. When to use

Use this runbook for a source IP with a malicious reputation or a password spray in progress.

## 2. Steps

Add the IP to the identity provider's blocked list for 30 days, with the incident ID as the reason.

## 3. Limits

Never block shared corporate egress addresses or the VPN gateways; escalate to the network team instead.
