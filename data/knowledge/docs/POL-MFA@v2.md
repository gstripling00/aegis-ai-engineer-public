---
doc_id: POL-MFA
title: Multi-Factor Authentication Policy
doc_type: policy
collection: policies
version: v2
status: APPROVED
scope: training-org
owner: identity-team
effective: 2025-11-01
supersedes: v1
classification: internal
readers: [investigation, analyst]
---

# Multi-Factor Authentication Policy

## 1. Purpose

This policy requires a second factor for every sign-in to company systems.

## 2. Approved factors

Approved factors are a phishing-resistant security key or the company authenticator app with number matching. SMS codes are not approved.

## 3. Step-up verification

A sign-in rated high risk requires step-up verification: the user must re-authenticate with a security key before the session continues.

## 4. Repeated push prompts

More than five declined or ignored authenticator prompts within ten minutes is treated as an MFA fatigue attack and must be investigated.

## 5. Exceptions

Temporary MFA exceptions are limited to 24 hours, require service desk approval, and are logged.
