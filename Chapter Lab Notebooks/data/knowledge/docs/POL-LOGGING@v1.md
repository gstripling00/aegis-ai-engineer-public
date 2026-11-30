---
doc_id: POL-LOGGING
title: Security Logging and Retention Standard
doc_type: policy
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

# Security Logging and Retention Standard

## 1. Purpose

This policy sets which security logs are kept and for how long.

## 2. Required logs

Authentication, VPN, endpoint, and email security logs are collected centrally.

## 3. Retention

Security logs are kept for 400 days. Logs tied to an open incident are kept until the incident closes, then for one more year.

## 4. Access to logs

Only security operations and audit may search security logs. Every search is itself logged.
