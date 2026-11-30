---
doc_id: POL-INCIDENT-RESPONSE
title: Incident Response Policy
doc_type: policy
collection: policies
version: v3
status: APPROVED
scope: training-org
owner: security-operations
effective: 2025-05-01
supersedes: v2
classification: internal
readers: [investigation, analyst]
---

# Incident Response Policy

## 1. Purpose

This policy defines how security incidents are declared, handled, and closed.

## 2. Roles

Every incident has one incident lead from security operations. The lead owns decisions until the incident is closed or handed off in writing.

## 3. Declaring an incident

An alert becomes an incident when an investigation confirms, or cannot rule out, unauthorized access to an account, system, or data. Once declared, the incident lead opens an incident record, assigns a severity using STD-SEVERITY, and notifies the on-call manager. The record captures the alert IDs, the accounts and systems involved, the evidence reviewed so far, and every decision with the time it was made and the person or system that made it. Severity can be raised at any time and lowered only by the incident lead with a written reason. The record is the single source of truth for the incident: chat messages, emails, and call notes are summarized into it at least once per shift, and a decision made anywhere else is not final until it is entered in the record. Every entry is timestamped in UTC. Access to the record is limited to the incident team, legal, and audit, and every view of it is logged. When more than one alert turns out to belong to the same incident, the lead links them to one record instead of opening a second one, and notes which alert came first. For severity 1 and 2 incidents, the lead also starts a bridge call within 30 minutes and posts updates in the incident channel at least every hour until containment. Evidence must be preserved before any containment step that could destroy it, following RB-EVIDENCE-HANDLING. If personal data may be involved, the lead notifies the privacy office within 24 hours, even if the investigation is still open.

## 4. Containment

Containment actions, such as disabling an account or isolating a device, require approval from the incident lead and are recorded in the incident record.

## 5. Closing

An incident is closed when containment is confirmed and the root cause is recorded. Lessons learned are reviewed within ten business days.
