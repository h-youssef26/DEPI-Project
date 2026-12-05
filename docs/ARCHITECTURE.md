# Architecture and data flow

```
AWS config change
  -> CloudTrail -> EventBridge rules -> SQS queue (+DLQ)                      [Part 1 infra / your AWS]
        -> SqsConsumer thread (long poll 20 s, backoff)  or  POST /ingest/sqs
        -> validate (JSON? CloudTrail event? event_id?)  -- invalid/irrelevant: event_log(reason), message deleted
        -> normalize -> event_to_changes -----------------------------\
                                                                       v
Part 1 collector (read-only) -> snapshots -> diff_snapshots ---> ingest_changes  (ONE TRANSACTION)
        ^ Scanner thread / POST /scan                              1 dedupe (event_id / dedup_key)
                                                                    2 merge same change from the other source
                                                                    3 assess (severity, score, review status, reasons)
                                                                    4 persist change (+ previous/new configuration)
                                                                    5 incident decision + grouping + rebuild
        SQS message deleted only after the transaction committed (failure -> processing_failures, retry, DLQ)
  -> SQLite -> Flask REST API -> dashboard (polling every 8 s)
```
Snapshot source for events: a snapshot younger than `SNAPSHOT_MIN_INTERVAL_SEC` (60 s) is reused, so a burst of events does not
trigger one full AWS collection per event.

## Detection source tracking and dedupe
* Same `event_id` twice -> `duplicate` (logged). Same snapshot pair twice -> same `dedup_key` -> no duplicate record.
* A change seen by SQS **and** snapshot diff (same resource, compatible aspect, event time inside the diff window +/- 180 s)
  is **one** change with `detection_sources = ["snapshot_diff","sqs"]`; the diff supplies the exact before/after configuration.

## Classification (all changes, context-aware)
Severity: CRITICAL / HIGH / MEDIUM / LOW / INFORMATIONAL, score 0-100 inside the band. Review status: expected, requires_review,
suspicious, confirmed_high_risk (editable by the analyst). Inputs: reachability (SG attached to a public-IP instance in a routed
subnet), attack paths through the resource (graph), port class (admin / database / web / other), source scope (world / broad /
range / single / private / SG), IAM policy analysis (admin, service wildcards, privilege-escalation actions, managed policy names,
trust policy principals), S3 sensitivity/environment tags, public policy/ACL/Block Public Access, route/IGW/subnet exposure.
Example (TCP 8080 from 0.0.0.0/0): reachable + unknown service = MEDIUM, requires review, escalated to an incident; on a group
attached to nothing reachable = LOW, requires review, no incident (can be escalated); with an attack path to sensitive data = HIGH.

## Incident policy
CRITICAL/HIGH -> incident automatically. MEDIUM -> incident when exposure/privilege indicators exist ("escalate"), otherwise review
queue. LOW/INFORMATIONAL -> change history only. **Every change stores `incident_decision`**, the explicit explanation.
Grouping: same known actor, or same resource, or resource on the incident's attack path, within `CORRELATION_WINDOW_MIN` (30);
resolved / false-positive incidents never absorb new changes. Related changes update the timeline; analyst notes survive rebuilds.

## Database (SQLite, existing tables kept; additions only)
New: `changes` (every detected change; previous/new configuration, severity, review status, sources, incident link, explanation),
`incident_changes` (incident <-> change), `event_log` (one row per processed/ignored/duplicate event with the reason),
`processing_failures` (errors, attempts, resolved flag). Unchanged: snapshots, change_events (raw events + idempotency),
incidents, incident_events, findings, attack_paths, remediation_actions, users. Incident statuses were renamed (see AUDIT).

## Frontend (frontend/, served at `/`)
Vanilla JS SPA, no build step, no CDN. Pages: Overview (cards, posture gauge, charts, recent activity), Change Monitoring (filters,
detail with side-by-side previous/new configuration, review controls), Incident Management (list, investigation view, status
management, fix preview + dry-run approval modal, remediation history, timeline), Resource Inventory (9 types, per-resource
configuration, relationships, findings), Attack Paths (SVG graph, red = attack path), Remediation (history, rollback); the Collect Changes button
(ingest + scan) is on the Overview. Polling every 8 s refreshes the current page and shows toasts for new incidents.
