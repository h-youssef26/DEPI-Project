# Audit of the previous delivery, and what was done about it

Part 1 (`AWS-CONF/`) was audited read-only and **not touched** (SHA-256 verified by a test).

## What already worked (kept, not rebuilt)
Part 1 collector and its snapshots; the security graph and attack-path logic; the SQLite store, JWT auth, remediation executor
with allow-lists / dry-run / rollback; incident verification; the read-only snapshot enrichment and Part 1 adapter.

## Problems found
| # | Problem | Evidence | Fix |
|---|---|---|---|
| 1 | Only 3 risky change types were detected; every other change was dropped silently (`ignored`) | old `handle_message`: non-risky -> store as ignored, no record | one generic change model for **all** resource types, created/modified/deleted; nothing dropped |
| 2 | Snapshot diff only looked at SG rules / IAM policies / S3 | old `config_diff.py` | generic diff over 9 resource types incl. instances, VPC, subnets, route tables, ENIs, IAM policies |
| 3 | Two inconsistent detection paths | SQS used the classifier, scan used a different generator | **one shared pipeline** (`Orchestrator.ingest_changes`) used by both |
| 4 | Same change seen by SQS and diff = two records | no cross-source identity | merge by resource + time window; `detection_sources` = `["snapshot_diff","sqs"]` |
| 5 | Severity was a fixed 4-level deny-list (web ports ignored, TCP 8080 unclassified) | `classifier.py` | context-aware 5-level assessment (reachability, attack paths, sensitivity, privilege); 8080 is flagged for review, never ignored |
| 6 | Incident statuses open/remediated/verified; no analyst workflow | `incidents.status` | Open / Under Review / In Progress / Resolved / False Positive + `PATCH /incidents/{id}/status` |
| 7 | SQS consumer existed only as a manual `POST /ingest/sqs`; no continuous worker; failures not recorded | `poll_sqs` | background consumer (long poll, exponential backoff), `processing_failures`, `event_log` with a reason for every ignored/duplicate/failed event |
| 8 | Part 1's own consumer (unchanged) deletes events that carry an `errorCode` and loops forever on messages without `event_id` (EventBridge uses `id`/`detail.eventID`) | `aws_collector.py` `process_sqs_messages` | not modifiable. Platform consumer handles raw EventBridge events itself; `docs/EVENTBRIDGE.md` explains why not to run both |
| 9 | EventBridge rule (team Terraform) watches ~30 risk-only API names: no VPC/subnet/route/ENI/instance-state/S3-create events | `originals_backup/csci-platform/infra/lab/events.tf` | `infra/eventbridge-rules.TEMPLATE.json` (72 APIs) + consistency test. **Not applied** (needs your approval) |
| 10 | Frontend: one page, JSON pop-ups after button clicks | old `static/index.html` | 6-page dashboard with live polling |
| 11 | Real bug found during testing: worker threads shadowed `Thread._stop` (broke `join()`) | test | renamed |

## Plan that was executed
1. Normalize everything to a *change record* (`changes/`): `snapshot_diff.py`, `from_event.py`.
2. One assessment function for all changes (`changes/assessment.py`).
3. One pipeline: dedupe -> merge sources -> assess -> persist -> incident decision/grouping, one DB transaction.
4. Incidents rebuilt from their changes (`intelligence/incident.py`), new statuses, analyst actions.
5. Workers, API additions, dashboard, tests, docs. Part 1 untouched.
